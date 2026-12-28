//! A [`Radio`] for tests, with no radio under it.
extern crate std;

use std::sync::Arc;
use std::sync::Mutex;
use std::vec::Vec;

use core::future::pending;
use core::future::poll_fn;
use core::sync::atomic::AtomicU32;
use core::sync::atomic::Ordering;
use core::task::Poll;
use std::time::Duration;
use std::time::Instant;

use byte::BytesExt;
use embedded_hal_async::delay::DelayNs;
use ieee802154::mac::Address;
use ieee802154::mac::ExtendedAddress;
use ieee802154::mac::FooterMode;
use ieee802154::mac::Frame;
use ieee802154::mac::FrameContent;
use ieee802154::mac::FrameType;
use ieee802154::mac::FrameVersion;
use ieee802154::mac::Header;
use ieee802154::mac::PanId;
use ieee802154::mac::ShortAddress;
use ieee802154::mac::command::AssociationStatus;
use ieee802154::mac::command::Command;
use ieee802154::mac::security::SecurityContext;

use crate::frame;
use crate::mlme::MacError;
use crate::radio::AckRequest;
#[cfg(feature = "parent")]
use crate::radio::DeviceAddress;
#[cfg(feature = "parent")]
use crate::radio::ParentRadio;
use crate::radio::Radio;
use crate::radio::RadioConfig;
use crate::radio::RandomSource;
use crate::radio::RxMeta;
use crate::radio::RxWaiter;
use crate::radio::TxOutcome;
#[cfg(feature = "parent")]
use ieee802154::mac::command::CapabilityInformation;

/// The default EUI-64 [`MockRadio`] reports.
pub const MOCK_IEEE_ADDRESS: u64 = 0x0011_2233_4455_6677;

/// A decoded data frame the MAC transmitted.
#[derive(Debug, Clone)]
pub struct SentFrame {
    pub destination: Option<Address>,
    pub source: Option<Address>,
    pub payload: Vec<u8>,
    pub ack: AckRequest,
}

#[derive(Default)]
struct State {
    rx: Vec<Vec<u8>>,
    tx: Vec<(Vec<u8>, AckRequest)>,
    outcomes: Vec<TxOutcome>,
    configs: Vec<RadioConfig>,
    ieee_address: Option<u64>,
    seq: u8,
    #[cfg(feature = "parent")]
    frame_pending: Vec<DeviceAddress>,
    #[cfg(feature = "parent")]
    now_us: u64,
}

/// A radio recording transmissions and replaying queued frames; clones share
/// state.
#[derive(Clone, Default)]
pub struct MockRadio {
    state: Arc<Mutex<State>>,
}

impl MockRadio {
    /// Acknowledges every transmission, frame pending clear.
    pub fn acking() -> Self {
        Self::with_outcomes(&[TxOutcome {
            acked: true,
            frame_pending: false,
        }])
    }

    /// Acknowledges nothing.
    pub fn silent() -> Self {
        Self::with_outcomes(&[TxOutcome {
            acked: false,
            frame_pending: false,
        }])
    }

    /// Replays one outcome per transmission, repeating the last.
    pub fn with_outcomes(outcomes: &[TxOutcome]) -> Self {
        let this = Self::default();
        this.state.lock().unwrap().outcomes = outcomes.to_vec();
        this
    }

    /// Reports `address` as the EUI-64; set before
    /// [`SoftMac::new`](crate::mlme::SoftMac::new).
    pub fn with_ieee_address(self, address: u64) -> Self {
        self.with_state(|s| s.ieee_address = Some(address));
        self
    }

    fn with_state<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.state.lock().unwrap())
    }

    /// Queues a PSDU for reception, FCS excluded.
    pub fn queue_psdu(&self, psdu: Vec<u8>) {
        self.with_state(|s| s.rx.push(psdu));
    }

    /// Queues a data frame carrying `payload` for reception.
    pub fn queue_data_frame(&self, from: Address, to: Address, payload: &[u8]) {
        let mut buf = [0u8; frame::MAX_PHY_PACKET_SIZE];
        let seq = self.with_state(|s| {
            s.seq = s.seq.wrapping_add(1);
            s.seq
        });
        let written = frame::data(seq, to, Some(from), payload, &mut buf)
            .expect("mock data frame should encode");
        self.queue_psdu(buf[..written].to_vec());
    }

    /// Queues a data frame whose frame pending bit announces more data for
    /// the receiver (7.2.1.1.3).
    pub fn queue_data_frame_with_more_pending(&self, from: Address, to: Address, payload: &[u8]) {
        self.queue_data_frame(from, to, payload);
        // frame pending is bit 4 of the frame control field
        self.with_state(|s| s.rx.last_mut().expect("just queued")[0] |= 0x10);
    }

    /// Queues an association response for reception (7.3.2).
    pub fn queue_association_response(
        &self,
        from: Address,
        to: ExtendedAddress,
        short: u16,
        status: AssociationStatus,
    ) {
        let header = Header {
            frame_type: FrameType::MacCommand,
            frame_pending: false,
            ack_request: true,
            pan_id_compress: false,
            seq_no_suppress: false,
            ie_present: false,
            version: FrameVersion::Ieee802154_2003,
            seq: self.with_state(|s| {
                s.seq = s.seq.wrapping_add(1);
                s.seq
            }),
            destination: Some(Address::Extended(PanId::broadcast(), to)),
            source: Some(from),
            auxiliary_security_header: None,
        };
        let content =
            FrameContent::Command(Command::AssociationResponse(ShortAddress(short), status));
        let mut buf = [0u8; frame::MAX_PHY_PACKET_SIZE];
        let offset = &mut 0;
        buf.write_with(offset, header, &Some(&mut SecurityContext::no_security()))
            .expect("mock association response header should encode");
        buf.write_with(offset, content, ())
            .expect("mock association response body should encode");
        self.queue_psdu(buf[..*offset].to_vec());
    }

    /// Queues a MAC command frame for reception.
    #[cfg(feature = "parent")]
    pub fn queue_command(&self, from: Option<Address>, to: Option<Address>, command: Command) {
        let header = Header {
            frame_type: FrameType::MacCommand,
            frame_pending: false,
            ack_request: to.is_some_and(|to| !frame::is_broadcast(to)),
            pan_id_compress: from.is_some() && to.is_some(),
            seq_no_suppress: false,
            ie_present: false,
            version: FrameVersion::Ieee802154_2003,
            seq: self.with_state(|s| {
                s.seq = s.seq.wrapping_add(1);
                s.seq
            }),
            destination: to,
            source: from,
            auxiliary_security_header: None,
        };
        let mut buf = [0u8; frame::MAX_PHY_PACKET_SIZE];
        let offset = &mut 0;
        buf.write_with(offset, header, &Some(&mut SecurityContext::no_security()))
            .expect("mock command header should encode");
        buf.write_with(offset, FrameContent::Command(command), ())
            .expect("mock command body should encode");
        self.queue_psdu(buf[..*offset].to_vec());
    }

    /// Queues a beacon request for reception (7.3.2.4).
    #[cfg(feature = "parent")]
    pub fn queue_beacon_request(&self) {
        let broadcast = Address::Short(PanId::broadcast(), ShortAddress::broadcast());
        self.queue_command(None, Some(broadcast), Command::BeaconRequest);
    }

    /// Queues an association request from `device` for reception (7.3.1.1).
    #[cfg(feature = "parent")]
    pub fn queue_association_request(
        &self,
        device: u64,
        to: Address,
        capabilities: CapabilityInformation,
    ) {
        let from = Address::Extended(PanId::broadcast(), ExtendedAddress(device));
        self.queue_command(
            Some(from),
            Some(to),
            Command::AssociationRequest(capabilities),
        );
    }

    /// Queues a data request from `from` for reception (7.3.2.1).
    #[cfg(feature = "parent")]
    pub fn queue_data_request(&self, from: Address, to: Option<Address>) {
        self.queue_command(Some(from), to, Command::DataRequest);
    }

    /// The devices whose data requests are acknowledged with frame pending.
    #[cfg(feature = "parent")]
    pub fn frame_pending(&self) -> Vec<DeviceAddress> {
        self.with_state(|s| s.frame_pending.clone())
    }

    /// Moves the clock [`ParentRadio::now_us`] reports forward.
    #[cfg(feature = "parent")]
    pub fn advance_clock(&self, us: u64) {
        self.with_state(|s| s.now_us += us);
    }

    /// All transmitted PSDUs, oldest first.
    pub fn transmissions(&self) -> Vec<(Vec<u8>, AckRequest)> {
        self.with_state(|s| s.tx.clone())
    }

    /// How many beacon requests were transmitted, one per channel an active
    /// scan covers.
    pub fn beacon_requests(&self) -> usize {
        self.transmissions()
            .iter()
            .filter(|(psdu, _)| {
                psdu.read_with::<Frame<'_>>(&mut 0, FooterMode::None)
                    .is_ok_and(|frame| {
                        matches!(frame.content, FrameContent::Command(Command::BeaconRequest))
                    })
            })
            .count()
    }

    /// All transmitted data frames, decoded.
    pub fn data_frames(&self) -> Vec<SentFrame> {
        self.transmissions()
            .iter()
            .filter_map(|(psdu, ack)| {
                let frame: Frame<'_> = psdu.read_with(&mut 0, FooterMode::None).ok()?;
                matches!(frame.content, FrameContent::Data).then(|| SentFrame {
                    destination: frame.header.destination,
                    source: frame.header.source,
                    payload: frame.payload.to_vec(),
                    ack: *ack,
                })
            })
            .collect()
    }

    /// The most recently transmitted data frame.
    pub fn last_data_frame(&self) -> Option<SentFrame> {
        self.data_frames().pop()
    }

    /// The configuration last applied, or the default if none was.
    pub fn config(&self) -> RadioConfig {
        self.with_state(|s| s.configs.last().copied().unwrap_or_default())
    }

    /// Every configuration applied, oldest first.
    pub fn configs(&self) -> Vec<RadioConfig> {
        self.with_state(|s| s.configs.clone())
    }
}

/// A busy-waking host delay that needs no async runtime.
#[derive(Clone, Copy, Debug, Default)]
pub struct MockDelay;

impl DelayNs for MockDelay {
    async fn delay_ns(&mut self, ns: u32) {
        let deadline = Instant::now() + Duration::from_nanos(u64::from(ns));
        poll_fn(|cx| {
            if Instant::now() >= deadline {
                Poll::Ready(())
            } else {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        })
        .await;
    }
}

impl Radio for MockRadio {
    type Error = MacError;
    type Delay = MockDelay;
    type RxWaiter = MockRxWaiter;
    type Random = MockRandom;

    fn delay(&self) -> Self::Delay {
        MockDelay
    }

    fn rx_waiter(&self) -> Self::RxWaiter {
        MockRxWaiter(self.clone())
    }

    fn random(&self) -> Self::Random {
        MockRandom(AtomicU32::new(0x1234_5678))
    }

    fn ieee_address(&self) -> u64 {
        self.with_state(|s| s.ieee_address.unwrap_or(MOCK_IEEE_ADDRESS))
    }

    fn configure(&mut self, config: &RadioConfig) {
        self.with_state(|s| s.configs.push(*config));
    }

    async fn transmit(&mut self, psdu: &[u8], ack: AckRequest) -> Result<TxOutcome, Self::Error> {
        self.with_state(|s| {
            s.tx.push((psdu.to_vec(), ack));
            let i = (s.tx.len() - 1).min(s.outcomes.len().saturating_sub(1));
            Ok(*s.outcomes.get(i).unwrap_or(&TxOutcome {
                acked: true,
                frame_pending: false,
            }))
        })
    }

    fn try_receive(&mut self, buf: &mut [u8]) -> Result<Option<RxMeta>, Self::Error> {
        let Some(psdu) = self.with_state(|s| (!s.rx.is_empty()).then(|| s.rx.remove(0))) else {
            return Ok(None);
        };
        let len = psdu.len().min(buf.len());
        buf[..len].copy_from_slice(&psdu[..len]);
        Ok(Some(RxMeta { len, lqi: 255 }))
    }
}

/// Resolves while frames are queued; never wakes otherwise.
pub struct MockRxWaiter(MockRadio);

/// A deterministic xorshift sequence.
pub struct MockRandom(AtomicU32);

impl RandomSource for MockRandom {
    fn random_u32(&self) -> u32 {
        let mut x = self.0.load(Ordering::Relaxed);
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.0.store(x, Ordering::Relaxed);
        x
    }
}

impl RxWaiter for MockRxWaiter {
    async fn wait(&self) {
        if self.0.with_state(|s| s.rx.is_empty()) {
            pending::<()>().await;
        }
    }
}

#[cfg(feature = "parent")]
impl ParentRadio for MockRadio {
    fn set_frame_pending(&mut self, device: DeviceAddress, pending: bool) -> bool {
        self.with_state(|s| {
            s.frame_pending.retain(|&d| d != device);
            if pending {
                s.frame_pending.push(device);
            }
            true
        })
    }

    fn now_us(&self) -> u64 {
        self.with_state(|s| s.now_us)
    }
}
