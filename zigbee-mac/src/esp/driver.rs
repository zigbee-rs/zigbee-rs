use core::cell::RefCell;
use core::future::poll_fn;
use core::sync::atomic::AtomicU32;
use core::sync::atomic::Ordering;
use core::task::Poll;

use critical_section::Mutex;

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use embassy_sync::waitqueue::MultiWakerRegistration;
use embassy_time::Timer;
use esp_hal::efuse;
use esp_hal::rng::Rng;
use esp_hal::rtc_cntl::WakeLock;
use esp_radio::ieee802154::Config;
use esp_radio::ieee802154::Ieee802154;
use zigbee_types::select;

use crate::frame::FCS_LEN;
use crate::mlme::MacError;
use crate::radio::AckRequest;
use crate::radio::Radio;
use crate::radio::RadioConfig;
use crate::radio::RandomSource;
use crate::radio::RxMeta;
use crate::radio::RxWaiter;
use crate::radio::TxOutcome;
use crate::radio::rssi_to_lqi;

const FRAME_SIZE: usize = 129;

// Outcome of a transmission, reported by the radio's tx-done / tx-failed
// interrupts. Failed covers no-ack (after the hardware's 200ms ack wait),
// cca-busy and coex aborts
#[derive(Clone, Copy)]
enum TxEvent {
    Done,
    Failed,
}

static TX_SIGNAL: Signal<CriticalSectionRawMutex, TxEvent> = Signal::new();
static RX_REPORTED: AtomicU32 = AtomicU32::new(0);
static RX_DRAINED: AtomicU32 = AtomicU32::new(0);
static RX_WAKERS: Mutex<RefCell<MultiWakerRegistration<4>>> =
    Mutex::new(RefCell::new(MultiWakerRegistration::new()));

// safety net above the hardware's 200ms ack wait; exceeding this with both
// tx-done and tx-failed wired means a genuinely lost interrupt
const TX_DONE_TIMEOUT_MS: u64 = 250;

// inserts 0xFF, 0xFE after the OUI per the IEEE EUI-64 conversion convention:
// AA:BB:CC:DD:EE:FF -> AA:BB:CC:FF:FE:DD:EE:FF
fn eui48_to_eui64(mac: [u8; 6]) -> u64 {
    u64::from_be_bytes([mac[0], mac[1], mac[2], 0xFF, 0xFE, mac[3], mac[4], mac[5]])
}

/// The 802.15.4 radio of an ESP32-C6, -H2 or -C5 as a
/// [`Radio`](crate::radio::Radio).
pub struct Ieee802154Driver<'a> {
    driver: Ieee802154<'a>,
    config: Config,
    ieee_address: ieee802154::mac::ExtendedAddress,
    receiving: Option<WakeLock>,
}

impl<'a> Ieee802154Driver<'a> {
    /// Takes over the radio peripheral, configured by `config` until the
    /// [`SoftMac`](crate::mlme::SoftMac) applies its own addressing and channel.
    pub fn new(ieee802154: Ieee802154<'a>, config: Config) -> Self {
        let mac_bytes: [u8; 6] = efuse::base_mac_address()
            .as_bytes()
            .try_into()
            .expect("6-byte MAC");
        let ieee_address = ieee802154::mac::ExtendedAddress(eui48_to_eui64(mac_bytes));

        let mut driver = Self {
            driver: ieee802154,
            config,
            ieee_address,
            receiving: None,
        };

        driver
            .driver
            .set_rx_available_callback_fn(Self::rx_callback);
        driver.driver.set_tx_done_callback_fn(Self::tx_callback);
        driver
            .driver
            .set_tx_failed_callback_fn(Self::tx_failed_callback);

        driver.apply(false);

        driver
    }

    fn apply(&mut self, rx_on_when_idle: bool) {
        self.config.auto_ack_tx = true;
        self.config.auto_ack_rx = true;
        self.config.rx_when_idle = rx_on_when_idle;
        self.config.modem_sleep = !rx_on_when_idle;
        self.config.ext_addr = Some(self.ieee_address.0);
        self.driver.set_config(self.config);
        // config applies only when rx or tx starts and start_receive is a
        // no-op while receiving so stop first
        self.driver.sleep();
        if rx_on_when_idle {
            self.receiving.get_or_insert_with(WakeLock::new);
            self.driver.start_receive();
        } else {
            self.receiving = None;
        }
    }

    fn rx_callback() {
        critical_section::with(|cs| {
            RX_REPORTED.fetch_add(1, Ordering::Relaxed);
            RX_WAKERS.borrow_ref_mut(cs).wake();
        });
    }

    fn tx_callback() {
        TX_SIGNAL.signal(TxEvent::Done);
    }

    fn tx_failed_callback() {
        TX_SIGNAL.signal(TxEvent::Failed);
    }

    async fn transmit_frame(&mut self, frame: &[u8]) -> Result<(), MacError> {
        let _awake = WakeLock::new();
        TX_SIGNAL.reset();
        self.driver.transmit_raw(frame, true)?;
        // bound the wait: a lost interrupt would otherwise block here forever
        // while holding the radio lock, wedging the whole stack
        select! {
            () = Timer::after_millis(TX_DONE_TIMEOUT_MS) => Err(MacError::TxTimeout),
            event = TX_SIGNAL.wait() => match event {
                TxEvent::Done => Ok(()),
                TxEvent::Failed => Err(MacError::TxFailed),
            },
        }
    }

    fn last_tx_acked(&self) -> bool {
        self.driver.get_ack_frame().is_some()
    }

    fn last_ack_frame_pending(&self) -> Option<bool> {
        // data[0] is the PHR length; data[1] is the low byte of the MAC frame
        // control field, whose bit 4 is the frame-pending flag
        self.driver
            .get_ack_frame()
            .and_then(|ack| ack.data.get(1).map(|fcf| fcf & 0x10 != 0))
    }
}

impl Radio for Ieee802154Driver<'_> {
    type Error = MacError;
    type Delay = embassy_time::Delay;
    type RxWaiter = RxPending;
    type Random = Rng;

    fn delay(&self) -> Self::Delay {
        embassy_time::Delay
    }

    fn rx_waiter(&self) -> Self::RxWaiter {
        RxPending
    }

    fn random(&self) -> Self::Random {
        Rng::new()
    }

    fn ieee_address(&self) -> u64 {
        self.ieee_address.0
    }

    fn configure(&mut self, config: &RadioConfig) {
        self.config.channel = config.channel;
        self.config.pan_id = config.pan_id;
        self.config.short_addr = config.short_address;
        self.config.promiscuous = config.promiscuous;
        #[cfg(feature = "parent")]
        {
            self.config.coordinator = config.pan_coordinator;
        }
        self.apply(config.rx_on_when_idle);
    }

    async fn transmit(&mut self, psdu: &[u8], ack: AckRequest) -> Result<TxOutcome, Self::Error> {
        // esp-radio overwrites an fcs placeholder
        let end = psdu.len() + FCS_LEN;
        if end > FRAME_SIZE {
            return Err(MacError::FrameTooLong);
        }
        let mut frame = [0u8; FRAME_SIZE];
        frame[..psdu.len()].copy_from_slice(psdu);

        match self.transmit_frame(&frame[..end]).await {
            Ok(()) => Ok(TxOutcome {
                acked: ack == AckRequest::None || self.last_tx_acked(),
                frame_pending: self.last_ack_frame_pending().unwrap_or(false),
            }),
            // tx failed covers no-ack, cca busy and coex abort, all worth a retry
            Err(MacError::TxFailed) if ack == AckRequest::Expected => Ok(TxOutcome {
                acked: false,
                frame_pending: false,
            }),
            Err(e) => Err(e),
        }
    }

    fn try_receive(&mut self, buf: &mut [u8]) -> Result<Option<RxMeta>, Self::Error> {
        loop {
            // reading the queue restarts rx, aborting a frame on the air
            let reported = RX_REPORTED.load(Ordering::Relaxed);
            if reported == RX_DRAINED.load(Ordering::Relaxed) {
                return Ok(None);
            }
            let Some(raw) = self.driver.raw_received() else {
                // the queue held less than was reported, so resynchronise; a
                // frame reported during the read keeps the counts apart
                RX_DRAINED.store(reported, Ordering::Relaxed);
                return Ok(None);
            };
            // one report per queued frame, so taking one out settles one
            RX_DRAINED.fetch_add(1, Ordering::Relaxed);
            // data[0] is the phr; rssi replaces the first fcs byte
            let phr = usize::from(raw.data[0]);
            if phr < FCS_LEN || phr >= raw.data.len() {
                defmt_or_log::debug!("[MAC] discarding frame with PHR {}", phr);
                continue;
            }
            let rssi = raw.data[phr - 1] as i8;
            let psdu = &raw.data[1..][..phr - FCS_LEN];
            let len = psdu.len().min(buf.len());
            buf[..len].copy_from_slice(&psdu[..len]);
            return Ok(Some(RxMeta {
                len,
                lqi: rssi_to_lqi(rssi),
            }));
        }
    }
}

impl RandomSource for Rng {
    fn random_u32(&self) -> u32 {
        self.random()
    }
}

/// Resolves while the radio holds frames not yet received.
pub struct RxPending;

impl RxWaiter for RxPending {
    async fn wait(&self) {
        poll_fn(|cx| {
            critical_section::with(|cs| {
                if RX_REPORTED.load(Ordering::Relaxed) != RX_DRAINED.load(Ordering::Relaxed) {
                    return Poll::Ready(());
                }
                RX_WAKERS.borrow_ref_mut(cs).register(cx.waker());
                Poll::Pending
            })
        })
        .await;
    }
}
