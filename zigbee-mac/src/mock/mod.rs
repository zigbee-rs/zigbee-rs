//! A [`RadioDriver`] for tests, with no radio under it.
//!
//! [`Mlme::new`](crate::mlme::Mlme::new) takes the radio by value, so this is a
//! cheap handle over shared state: clone one before handing it to the MAC and
//! the clone still queues frames into it and reads back what was sent.
//!
//! It doubles as the worked example of an out-of-tree driver — it implements
//! the trait with no backend feature, reaching for nothing but the public API.
extern crate std;

use std::sync::Arc;
use std::sync::Mutex;
use std::vec::Vec;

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
use crate::radio::RadioDriver;
use crate::radio::RxMeta;
use crate::radio::TxOutcome;

/// The EUI-64 [`MockRadio`] reports, so tests can assert on addressing.
pub const MOCK_IEEE_ADDRESS: u64 = 0x0011_2233_4455_6677;

/// One transmission the MAC handed down, decoded.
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
    channel: u8,
    pan_id: Option<u16>,
    short_address: Option<u16>,
    ieee_address: Option<u64>,
    promiscuous: bool,
    rx_when_idle: bool,
    slept: bool,
    seq: u8,
}

/// A radio that records what the MAC asked of it and replays what the test
/// told it to answer. Clones share one state.
#[derive(Clone, Default)]
pub struct MockRadio {
    state: Arc<Mutex<State>>,
}

impl MockRadio {
    /// Every transmission is acknowledged, with frame-pending clear.
    pub fn acking() -> Self {
        Self::with_outcomes(&[TxOutcome {
            acked: true,
            frame_pending: false,
        }])
    }

    /// Nothing is ever acknowledged, so the MAC exhausts `aMaxFrameRetries`.
    pub fn silent() -> Self {
        Self::with_outcomes(&[TxOutcome {
            acked: false,
            frame_pending: false,
        }])
    }

    /// Replayed one per transmission; the last repeats once exhausted.
    pub fn with_outcomes(outcomes: &[TxOutcome]) -> Self {
        let this = Self::default();
        this.state.lock().unwrap().outcomes = outcomes.to_vec();
        this
    }

    /// Report `address` as the device's EUI-64. Must be set before
    /// [`Mlme::new`](crate::mlme::Mlme::new), which reads it once.
    pub fn with_ieee_address(self, address: u64) -> Self {
        self.with_state(|s| s.ieee_address = Some(address));
        self
    }

    fn with_state<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.state.lock().unwrap())
    }

    /// Hand the MAC a PSDU verbatim, FCS excluded.
    pub fn queue_psdu(&self, psdu: Vec<u8>) {
        self.with_state(|s| s.rx.push(psdu));
    }

    /// Hand the MAC a data frame carrying `payload`, as a parent would.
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

    /// Hand the MAC an association response, as a parent would (7.3.2).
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

    /// Every transmission, oldest first, as raw PSDUs.
    pub fn transmissions(&self) -> Vec<(Vec<u8>, AckRequest)> {
        self.with_state(|s| s.tx.clone())
    }

    /// The data frames the MAC sent, decoded. Command frames and beacons are
    /// skipped, so a test can assert on what a layer above actually sent.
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

    /// The most recent data frame, for the common single-send assertion.
    pub fn last_data_frame(&self) -> Option<SentFrame> {
        self.data_frames().pop()
    }

    /// `phyCurrentChannel`, as last set.
    pub fn channel(&self) -> u8 {
        self.with_state(|s| s.channel)
    }

    /// `macPANId`, as last set.
    pub fn pan_id(&self) -> Option<u16> {
        self.with_state(|s| s.pan_id)
    }

    /// `macShortAddress`, as last set.
    pub fn short_address(&self) -> Option<u16> {
        self.with_state(|s| s.short_address)
    }

    /// `macPromiscuousMode`, as last set.
    pub fn is_promiscuous(&self) -> bool {
        self.with_state(|s| s.promiscuous)
    }

    /// `macRxOnWhenIdle`, as last set.
    pub fn rx_when_idle(&self) -> bool {
        self.with_state(|s| s.rx_when_idle)
    }

    /// Whether the MAC ever put the radio to sleep.
    pub fn slept(&self) -> bool {
        self.with_state(|s| s.slept)
    }
}

/// Host timing for the mock, so a test needs no timer crate and no async
/// runtime: the future wakes itself until the deadline passes, which the
/// spin-polling `block_on` the tests use drives to completion.
#[derive(Clone, Copy, Debug, Default)]
pub struct MockDelay;

impl DelayNs for MockDelay {
    async fn delay_ns(&mut self, ns: u32) {
        let deadline = Instant::now() + Duration::from_nanos(u64::from(ns));
        core::future::poll_fn(|cx| {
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

impl RadioDriver for MockRadio {
    type Error = MacError;
    type Delay = MockDelay;

    fn delay(&self) -> Self::Delay {
        MockDelay
    }

    fn ieee_address(&self) -> u64 {
        self.with_state(|s| s.ieee_address.unwrap_or(MOCK_IEEE_ADDRESS))
    }

    fn random_u32(&mut self) -> u32 {
        0x1234_5678
    }

    fn set_channel(&mut self, channel: u8) {
        self.with_state(|s| s.channel = channel);
    }

    fn set_pan_id(&mut self, pan_id: Option<u16>) {
        self.with_state(|s| s.pan_id = pan_id);
    }

    fn set_short_address(&mut self, address: Option<u16>) {
        self.with_state(|s| s.short_address = address);
    }

    fn set_promiscuous(&mut self, on: bool) {
        self.with_state(|s| s.promiscuous = on);
    }

    fn set_rx_when_idle(&mut self, on: bool) {
        self.with_state(|s| s.rx_when_idle = on);
    }

    fn sleep(&mut self) {
        self.with_state(|s| s.slept = true);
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

    async fn receive(&mut self, buf: &mut [u8]) -> Result<RxMeta, Self::Error> {
        // the guard must go before awaiting: a clone queueing a frame would
        // otherwise block on a lock this future holds across the await
        let queued = self.with_state(|s| (!s.rx.is_empty()).then(|| s.rx.remove(0)));
        let Some(psdu) = queued else {
            // nothing will ever arrive: let whatever timeout the MAC set win
            core::future::pending::<()>().await;
            unreachable!("pending never completes")
        };
        let len = psdu.len().min(buf.len());
        buf[..len].copy_from_slice(&psdu[..len]);
        Ok(RxMeta { len, lqi: 255 })
    }
}
