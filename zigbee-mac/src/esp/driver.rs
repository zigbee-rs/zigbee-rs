use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_sync::signal::Signal;
use embassy_time::Timer;
use esp_hal::efuse;
use esp_hal::rng::Rng;
use esp_hal::rtc_cntl::WakeLock;
use esp_radio::ieee802154::Config;
use esp_radio::ieee802154::Ieee802154;
use esp_radio::ieee802154::rssi_to_lqi;
use zigbee_types::select;

use crate::frame::FCS_LEN;
use crate::mlme::MacError;
use crate::radio::AckRequest;
use crate::radio::RadioDriver;
use crate::radio::RxMeta;
use crate::radio::TxOutcome;

// raw frame buffer, phr included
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
static RX_SIGNAL: Signal<CriticalSectionRawMutex, ()> = Signal::new();

// safety net above the hardware's 200ms ack wait; exceeding this with both
// tx-done and tx-failed wired means a genuinely lost interrupt
const TX_DONE_TIMEOUT_MS: u64 = 250;

// inserts 0xFF, 0xFE after the OUI per the IEEE EUI-64 conversion convention:
// AA:BB:CC:DD:EE:FF -> AA:BB:CC:FF:FE:DD:EE:FF
fn eui48_to_eui64(mac: [u8; 6]) -> u64 {
    u64::from_be_bytes([mac[0], mac[1], mac[2], 0xFF, 0xFE, mac[3], mac[4], mac[5]])
}

pub struct Ieee802154Driver<'a> {
    driver: Ieee802154<'a>,
    config: Config,
    /// IEEE 802.15.4 extended (EUI-64) address derived from the
    /// ESP32's factory-burned eFuse MAC address.
    ieee_address: ieee802154::mac::ExtendedAddress,
    rx_on_when_idle: bool,
    listening: bool,
    receiving: Option<WakeLock>,
}

impl<'a> Ieee802154Driver<'a> {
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
            rx_on_when_idle: false,
            listening: false,
            receiving: None,
        };

        driver
            .driver
            .set_rx_available_callback_fn(Self::rx_callback);
        driver.driver.set_tx_done_callback_fn(Self::tx_callback);
        driver
            .driver
            .set_tx_failed_callback_fn(Self::tx_failed_callback);

        driver.update_driver_config(|_| {});

        driver
    }

    /// The device's IEEE 802.15.4 extended (EUI-64) address.
    pub fn ieee_address(&self) -> ieee802154::mac::ExtendedAddress {
        self.ieee_address
    }

    /// The assigned short address, if any.
    pub fn short_address(&self) -> Option<u16> {
        self.config.short_addr
    }

    pub fn update_driver_config(&mut self, update_fn: impl Fn(&mut Config)) {
        update_fn(&mut self.config);
        let receiver_on = self.listening || self.rx_on_when_idle;
        self.config.auto_ack_tx = true;
        self.config.auto_ack_rx = true;
        self.config.rx_when_idle = receiver_on;
        self.config.modem_sleep = !receiver_on;
        self.config.ext_addr = Some(self.ieee_address.0);
        self.driver.set_config(self.config);
    }

    pub fn set_rx_on_when_idle(&mut self, on: bool) {
        self.rx_on_when_idle = on;
        self.idle();
    }

    pub fn listen(&mut self) {
        self.listening = true;
        self.idle();
    }

    pub fn end_listen(&mut self) {
        self.listening = false;
        self.idle();
    }

    pub fn idle(&mut self) {
        self.update_driver_config(|_| {});
        // config applies only when rx or tx starts and start_receive is a
        // no-op while receiving so stop first
        self.driver.sleep();
        if self.listening || self.rx_on_when_idle {
            self.receiving.get_or_insert_with(WakeLock::new);
            self.driver.start_receive();
        } else {
            self.receiving = None;
        }
    }

    fn rx_callback() {
        RX_SIGNAL.signal(());
    }

    fn tx_callback() {
        TX_SIGNAL.signal(TxEvent::Done);
    }

    fn tx_failed_callback() {
        TX_SIGNAL.signal(TxEvent::Failed);
    }

    // tx-done fires only after the ack, so `last_tx_acked` is valid on `Ok`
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

    /// Whether the most recent transmission was acknowledged. Only meaningful
    /// for acknowledgment-requested frames.
    pub fn last_tx_acked(&self) -> bool {
        self.driver.get_ack_frame().is_some()
    }

    /// The frame-pending bit of the acknowledgment to the most recent
    /// transmission, if one was received. `Some(true)` means the recipient has
    /// data buffered for this device (IEEE 802.15.4 7.2.1.1.3).
    pub fn last_ack_frame_pending(&self) -> Option<bool> {
        // data[0] is the PHR length; data[1] is the low byte of the MAC frame
        // control field, whose bit 4 is the frame-pending flag
        self.driver
            .get_ack_frame()
            .and_then(|ack| ack.data.get(1).map(|fcf| fcf & 0x10 != 0))
    }

    /// Clear the RX-available signal. Call this *before* draining the queue so
    /// a frame that arrives after the drain still leaves the signal set and
    /// wakes the next wait (avoids a lost-wakeup race).
    pub fn reset_rx_signal(&self) {
        RX_SIGNAL.reset();
    }

    /// Wait until the hardware signals a frame is available in the RX queue.
    /// Does not reset the signal — the caller resets via
    /// [`Self::reset_rx_signal`] before draining, so a signal raised
    /// between the drain and this wait is not lost.
    pub async fn wait_rx_available(&self) {
        RX_SIGNAL.wait().await;
    }

    /// Enter RX mode explicitly. Needed after channel changes or
    /// initial startup before the first TX triggers `rx_when_idle`.
    pub fn start_receive(&mut self) {
        self.driver.start_receive();
    }
}

impl RadioDriver for Ieee802154Driver<'_> {
    type Error = MacError;
    type Delay = embassy_time::Delay;

    fn delay(&self) -> Self::Delay {
        embassy_time::Delay
    }

    fn ieee_address(&self) -> u64 {
        self.ieee_address.0
    }

    fn random_u32(&mut self) -> u32 {
        Rng::new().random()
    }

    fn set_channel(&mut self, channel: u8) {
        self.update_driver_config(|config| config.channel = channel);
    }

    fn set_pan_id(&mut self, pan_id: Option<u16>) {
        self.update_driver_config(|config| config.pan_id = pan_id);
    }

    fn set_short_address(&mut self, address: Option<u16>) {
        self.update_driver_config(|config| config.short_addr = address);
    }

    fn set_promiscuous(&mut self, on: bool) {
        self.update_driver_config(|config| config.promiscuous = on);
    }

    fn set_rx_when_idle(&mut self, on: bool) {
        self.set_rx_on_when_idle(on);
    }

    fn sleep(&mut self) {
        self.idle();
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
            // tx failed covers no-ack, cca busy and coex abort; all worth a retry
            Err(MacError::TxFailed) if ack == AckRequest::Expected => Ok(TxOutcome {
                acked: false,
                frame_pending: false,
            }),
            Err(e) => Err(e),
        }
    }

    async fn receive(&mut self, buf: &mut [u8]) -> Result<RxMeta, Self::Error> {
        loop {
            // reset before draining so a frame arriving in between is not lost
            self.wait_rx_available().await;
            if let Some(raw) = self.driver.raw_received() {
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
                return Ok(RxMeta {
                    len,
                    lqi: rssi_to_lqi(rssi),
                });
            }
            self.reset_rx_signal();
        }
    }
}
