//! The MAC services of a parent: a router or coordinator that lets devices
//! associate and holds frames for the children that poll it (the FFD
//! primitives of IEEE 802.15.4-2003 7.1).
use core::mem;

use embedded_hal_async::delay::DelayNs;
use heapless::Deque;
use heapless::Vec;
use ieee802154::mac::Address;
use ieee802154::mac::ExtendedAddress;
use ieee802154::mac::Frame;
use ieee802154::mac::FrameContent;
use ieee802154::mac::FrameType;
use ieee802154::mac::Header;
use ieee802154::mac::PanId;
use ieee802154::mac::ShortAddress as MacShortAddress;
use ieee802154::mac::beacon::BeaconOrder;
use ieee802154::mac::beacon::SuperframeOrder;
use ieee802154::mac::beacon::SuperframeSpecification;
use ieee802154::mac::command::AssociationStatus;
use ieee802154::mac::command::CapabilityInformation;
use ieee802154::mac::command::Command;
use thiserror::Error;
use zigbee_types::select;
use zigbee_types::sync::SingleWaiterEvent;

use super::A_BASE_SUPER_FRAME_DURATION;
use super::DataIndication;
use super::Mac;
use super::MacError;
use super::SoftMac;
use super::State;
use super::role::Role;
use super::role::sealed::Sealed;
use crate::frame;
use crate::radio::DeviceAddress;
use crate::radio::ParentRadio;
use crate::radio::RandomSource;
use crate::radio::RxWaiter;

/// Indirect transactions held at once, across all children.
pub const MAX_TRANSACTIONS: usize = 8;

/// Indications buffered for [`ParentMac::next_indication`].
pub const MAX_INDICATIONS: usize = 4;

// data requests answered after one drain of the radio
const MAX_OWED_POLLS: usize = 4;

/// `aMaxBeaconPayloadLength` (7.4.1).
pub const MAX_BEACON_PAYLOAD_LENGTH: usize = 52;

// macTransactionPersistenceTime default (7.4.2); without beacons one period is
// aBaseSuperframeDuration symbols of 16 us
const TRANSACTION_PERSISTENCE_US: u64 = 0x01f4 * A_BASE_SUPER_FRAME_DURATION as u64 * 16;

const SHORT_ADDRESS_NONE: u16 = 0xffff;

const SHORT_ADDRESS_EXTENDED_ONLY: u16 = 0xfffe;

/// Why a [`ParentMac`] request failed.
#[non_exhaustive]
#[derive(Debug, Error)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ParentError {
    /// The MAC sub-layer failed.
    #[error(transparent)]
    Mac(#[from] MacError),
    /// MLME-START needs a short address (7.1.14.1.3).
    #[error("no short address assigned")]
    NoShortAddress,
    /// No room for another indirect transaction (7.5.5).
    #[error("no room for another indirect transaction")]
    TransactionOverflow,
    /// A parameter is out of range.
    #[error("invalid parameter")]
    InvalidParameter,
}

/// The result of an indirect transaction (7.1.12.1.1).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum TransactionStatus {
    /// The device polled and acknowledged the frame.
    Success,
    /// The device did not poll within `macTransactionPersistenceTime`.
    Expired,
    /// The device polled but did not acknowledge the frame.
    NoAck,
}

/// What the MAC reports to a parent's network layer.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ParentIndication {
    /// MLME-ASSOCIATE.indication (7.1.3.2): a device asks to join; answer
    /// with [`ParentMac::associate_response`].
    Associate {
        /// The device's extended address.
        #[cfg_attr(feature = "defmt", defmt(Debug2Format))]
        device: ExtendedAddress,
        /// What the device announced about itself.
        #[cfg_attr(feature = "defmt", defmt(Debug2Format))]
        capabilities: CapabilityInformation,
    },
    /// MLME-COMM-STATUS.indication (7.1.12.1) for an association response.
    CommStatus {
        /// The device the response was for.
        device: DeviceAddress,
        /// How the transaction ended.
        status: TransactionStatus,
    },
    /// MCPS-DATA.confirm (7.1.1.2) for [`ParentMac::transmit_indirect`].
    DataConfirm {
        /// The handle the transmission was requested with.
        handle: u8,
        /// How the transaction ended.
        status: TransactionStatus,
    },
}

/// The MAC sub-layer of a parent: a [`Mac`] that also lets devices associate
/// and holds frames for children that poll (IEEE 802.15.4-2003 7.1).
///
/// Command frames reach the parent only while a task awaits
/// [`Mac::receive`], so a parent keeps its receiver on and receives
/// continuously.
pub trait ParentMac: Mac {
    /// MLME-START.request for a PAN without beacons (7.1.14.1): from now on
    /// the device answers beacon requests and serves data requests.
    ///
    /// Needs a short address; `pan_coordinator` marks this device as the PAN
    /// coordinator.
    async fn start(&self, pan_coordinator: bool) -> Result<(), ParentError>;

    /// MLME-SET.request of `macAssociationPermit` (7.4.2).
    async fn set_association_permit(&self, permit: bool) -> Result<(), ParentError>;

    /// MLME-SET.request of `macBeaconPayload` (7.4.2), at most
    /// [`MAX_BEACON_PAYLOAD_LENGTH`] bytes.
    async fn set_beacon_payload(&self, payload: &[u8]) -> Result<(), ParentError>;

    /// MLME-ASSOCIATE.response (7.1.3.3), held until the device polls for it.
    ///
    /// The outcome arrives as [`ParentIndication::CommStatus`].
    async fn associate_response(
        &self,
        device: ExtendedAddress,
        short_address: MacShortAddress,
        status: AssociationStatus,
    ) -> Result<(), ParentError>;

    /// MCPS-DATA.request with indirect transmission (7.1.1.1): `payload` is
    /// held until `dest` polls for it.
    ///
    /// The outcome arrives as [`ParentIndication::DataConfirm`] with `handle`.
    async fn transmit_indirect(
        &self,
        dest: Address,
        payload: &[u8],
        handle: u8,
    ) -> Result<(), ParentError>;

    /// Waits for the next indication; call it from one task only.
    ///
    /// Transactions nobody polled for are reported as expired while a task
    /// awaits this.
    async fn next_indication(&self) -> Result<ParentIndication, ParentError>;
}

#[derive(Clone, Copy)]
enum TransactionKind {
    Data { handle: u8 },
    AssociationResponse,
}

struct Transaction {
    dest: DeviceAddress,
    kind: TransactionKind,
    expires_us: u64,
    psdu: [u8; frame::MAX_PHY_PACKET_SIZE],
    len: usize,
}

impl Transaction {
    fn indication(&self, status: TransactionStatus) -> ParentIndication {
        match self.kind {
            TransactionKind::Data { handle } => ParentIndication::DataConfirm { handle, status },
            TransactionKind::AssociationResponse => ParentIndication::CommStatus {
                device: self.dest,
                status,
            },
        }
    }
}

/// A router or coordinator: [`ParentMac`] on top of [`Mac`].
///
/// Create one with [`SoftMac::new_parent`].
pub struct Parent {
    started: bool,
    pan_coordinator: bool,
    association_permit: bool,
    beacon_payload: Vec<u8, MAX_BEACON_PAYLOAD_LENGTH>,
    bsn: frame::SeqNumber,
    transactions: Vec<Transaction, MAX_TRANSACTIONS>,
    indications: Deque<ParentIndication, MAX_INDICATIONS>,
    owed_beacon: bool,
    owed_polls: Vec<DeviceAddress, MAX_OWED_POLLS>,
}

impl Parent {
    fn new(bsn: u8) -> Self {
        Self {
            started: false,
            pan_coordinator: false,
            association_permit: false,
            beacon_payload: Vec::new(),
            bsn: frame::SeqNumber::new(bsn),
            transactions: Vec::new(),
            indications: Deque::new(),
            owed_beacon: false,
            owed_polls: Vec::new(),
        }
    }

    fn indicate(&mut self, indication: ParentIndication) {
        if self.indications.push_back(indication).is_err() {
            defmt_or_log::warn!("[MAC] indication queue full, dropping {:?}", indication);
        }
    }

    fn superframe(&self) -> SuperframeSpecification {
        SuperframeSpecification {
            beacon_order: BeaconOrder::OnDemand,
            superframe_order: SuperframeOrder::Inactive,
            final_cap_slot: 15,
            battery_life_extension: false,
            pan_coordinator: self.pan_coordinator,
            association_permit: self.association_permit,
        }
    }

    fn holds_for(&self, device: DeviceAddress) -> bool {
        self.transactions.iter().any(|t| t.dest == device)
    }

    fn note_command(&mut self, decoded: &Frame<'_>) {
        if !self.started {
            return;
        }
        let FrameContent::Command(command) = &decoded.content else {
            return;
        };
        match command {
            // 7.5.2.1.2: without beacons, a beacon request is answered with one
            Command::BeaconRequest => self.owed_beacon = true,
            // 7.5.3.1: ignored while association is not permitted
            Command::AssociationRequest(capabilities) if self.association_permit => {
                if let Some(Address::Extended(_, device)) = decoded.header.source {
                    self.indicate(ParentIndication::Associate {
                        device,
                        capabilities: *capabilities,
                    });
                }
            }
            Command::DataRequest => {
                let Some(device) = decoded.header.source.map(DeviceAddress::from) else {
                    return;
                };
                if !self.owed_polls.contains(&device) && self.owed_polls.push(device).is_err() {
                    defmt_or_log::warn!("[MAC] too many polls at once, dropping {:?}", device);
                }
            }
            _ => {}
        }
    }
}

impl Sealed for Parent {}

#[allow(private_interfaces)]
impl<R: ParentRadio> Role<R> for Parent {
    type Shared = SingleWaiterEvent;

    fn note_command(state: &mut State<R, Self>, frame: &Frame<'_>) {
        state.role.note_command(frame);
    }

    // 7.5.6.2: a frame without a destination addresses the pan coordinator
    fn accepts_without_destination(state: &State<R, Self>, header: &Header) -> bool {
        state.role.started
            && state.role.pan_coordinator
            && matches!(header.frame_type, FrameType::Data | FrameType::MacCommand)
            && header.destination.is_none()
            && header
                .source
                .is_some_and(|source| Some(source.pan_id().0) == state.config.pan_id)
    }

    // as the end device's, but answers the commands each drain noted
    async fn receive_data(
        mac: &SoftMac<R, Self>,
        buf: &mut [u8],
    ) -> Result<DataIndication, MacError> {
        loop {
            {
                let mut state = mac.queued_lock().await?;
                let data = state.try_recv_data(buf, frame::AddressFilter::accepts);
                let responded = state.respond().await;
                if !state.role.indications.is_empty() {
                    mac.shared.signal();
                }
                responded?;
                if let Some(data) = data? {
                    return Ok(DataIndication::new(data.len, data.lqi, data.src));
                }
            }
            mac.rx.wait().await;
        }
    }
}

impl<R: ParentRadio> SoftMac<R, Parent> {
    /// Creates the MAC of a router or coordinator over an initialised radio.
    pub fn new_parent(radio: R) -> Self {
        let bsn = radio.random().random_u32() as u8;
        Self::with_role(radio, Parent::new(bsn))
    }
}

impl<R: ParentRadio> State<R, Parent> {
    async fn respond(&mut self) -> Result<(), MacError> {
        if mem::take(&mut self.role.owed_beacon) {
            self.transmit_beacon().await?;
        }
        while let Some(device) = self.role.owed_polls.pop() {
            self.serve(device).await?;
        }
        Ok(())
    }

    async fn transmit_beacon(&mut self) -> Result<(), MacError> {
        let (Some(pan_id), Some(short)) = (self.config.pan_id, self.config.short_address) else {
            return Ok(());
        };
        // 7.5.2.4
        let source = match short {
            SHORT_ADDRESS_NONE => return Ok(()),
            SHORT_ADDRESS_EXTENDED_ONLY => {
                Address::Extended(PanId(pan_id), ExtendedAddress(self.radio.ieee_address()))
            }
            short => Address::Short(PanId(pan_id), MacShortAddress(short)),
        };
        let (psdu, len) = frame::beacon(
            self.role.bsn.next(),
            source,
            self.role.superframe(),
            &self.role.beacon_payload,
        )?;
        self.transmit_unacked(&psdu[..len]).await
    }

    // 7.5.6.3; a device's transactions go out in arrival order (7.5.5)
    async fn serve(&mut self, device: DeviceAddress) -> Result<(), MacError> {
        let now = self.radio.now_us();
        let mut live = self
            .role
            .transactions
            .iter()
            .enumerate()
            .filter(|(_, t)| t.dest == device && t.expires_us > now)
            .map(|(i, _)| i);
        let Some(index) = live.next() else {
            return Ok(());
        };
        let more = live.next().is_some();

        let transaction = &self.role.transactions[index];
        let mut psdu = transaction.psdu;
        let len = transaction.len;
        // frame pending is bit 4 of the frame control field (7.2.1.1.3)
        if more {
            psdu[0] |= 0x10;
        }
        let status = match self.transmit_acked(&psdu[..len]).await {
            Ok(_) => TransactionStatus::Success,
            Err(MacError::NoAck) => TransactionStatus::NoAck,
            Err(e) => return Err(e),
        };

        let transaction = self.role.transactions.remove(index);
        if !self.role.holds_for(device) {
            self.radio.set_frame_pending(device, false);
        }
        self.role.indicate(transaction.indication(status));
        Ok(())
    }

    fn enqueue(
        &mut self,
        dest: DeviceAddress,
        kind: TransactionKind,
        psdu: [u8; frame::MAX_PHY_PACKET_SIZE],
        len: usize,
    ) -> Result<(), ParentError> {
        if self.role.transactions.is_full() || !self.radio.set_frame_pending(dest, true) {
            return Err(ParentError::TransactionOverflow);
        }
        let transaction = Transaction {
            dest,
            kind,
            expires_us: self.radio.now_us() + TRANSACTION_PERSISTENCE_US,
            psdu,
            len,
        };
        // capacity checked above
        let _ = self.role.transactions.push(transaction);
        Ok(())
    }

    fn expire_transactions(&mut self) {
        let now = self.radio.now_us();
        while let Some(index) = self
            .role
            .transactions
            .iter()
            .position(|t| t.expires_us <= now)
        {
            let transaction = self.role.transactions.remove(index);
            if !self.role.holds_for(transaction.dest) {
                self.radio.set_frame_pending(transaction.dest, false);
            }
            self.role
                .indicate(transaction.indication(TransactionStatus::Expired));
        }
    }

    fn next_expiry_us(&self) -> Option<u64> {
        let now = self.radio.now_us();
        self.role
            .transactions
            .iter()
            .map(|t| t.expires_us.saturating_sub(now))
            .min()
    }
}

impl<R: ParentRadio> ParentMac for SoftMac<R, Parent> {
    async fn start(&self, pan_coordinator: bool) -> Result<(), ParentError> {
        let mut state = self.lock().await?;
        // 7.1.14.1.3
        if state
            .config
            .short_address
            .is_none_or(|short| short == SHORT_ADDRESS_NONE)
        {
            return Err(ParentError::NoShortAddress);
        }
        state.radio.set_pan_coordinator(pan_coordinator);
        state.role.pan_coordinator = pan_coordinator;
        state.role.started = true;
        Ok(())
    }

    async fn set_association_permit(&self, permit: bool) -> Result<(), ParentError> {
        self.lock().await?.role.association_permit = permit;
        Ok(())
    }

    async fn set_beacon_payload(&self, payload: &[u8]) -> Result<(), ParentError> {
        let payload = Vec::from_slice(payload).map_err(|_| ParentError::InvalidParameter)?;
        self.lock().await?.role.beacon_payload = payload;
        Ok(())
    }

    async fn associate_response(
        &self,
        device: ExtendedAddress,
        short_address: MacShortAddress,
        status: AssociationStatus,
    ) -> Result<(), ParentError> {
        let mut state = self.lock().await?;
        let pan_id = state.config.pan_id.ok_or(ParentError::InvalidParameter)?;
        let (psdu, len) = frame::association_response(
            state.seq.next(),
            PanId(pan_id),
            device,
            ExtendedAddress(state.radio.ieee_address()),
            short_address,
            status,
        )?;
        state.enqueue(
            DeviceAddress::Extended(device.0),
            TransactionKind::AssociationResponse,
            psdu,
            len,
        )
    }

    async fn transmit_indirect(
        &self,
        dest: Address,
        payload: &[u8],
        handle: u8,
    ) -> Result<(), ParentError> {
        // a broadcast is never held for a poll
        if frame::is_broadcast(dest) {
            return Err(ParentError::InvalidParameter);
        }
        let mut state = self.lock().await?;
        let source = Some(state.source_address(dest.pan_id()));
        let mut psdu = [0u8; frame::MAX_PHY_PACKET_SIZE];
        let len = frame::data(state.seq.next(), dest, source, payload, &mut psdu)?;
        state.enqueue(dest.into(), TransactionKind::Data { handle }, psdu, len)
    }

    async fn next_indication(&self) -> Result<ParentIndication, ParentError> {
        loop {
            let expiry_us = {
                let mut state = self.lock().await?;
                state.expire_transactions();
                if let Some(indication) = state.role.indications.pop_front() {
                    return Ok(indication);
                }
                state.next_expiry_us()
            };
            match expiry_us {
                Some(us) => {
                    let mut timer = self.delay.clone();
                    select! {
                        () = self.shared.wait() => {},
                        () = timer.delay_us(u32::try_from(us).unwrap_or(u32::MAX)) => {},
                    }
                }
                None => self.shared.wait().await,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use core::pin::pin;
    use core::task::Context;
    use core::task::Poll;
    use core::task::Waker;
    use std::thread::yield_now;
    use std::time::Duration;
    use std::time::Instant;
    use std::vec::Vec;

    use byte::BytesExt;
    use ieee802154::mac::FooterMode;

    use super::*;
    use crate::mlme::MacConfig;
    use crate::mock::MOCK_IEEE_ADDRESS;
    use crate::mock::MockRadio;
    use crate::radio::TxOutcome;
    use zigbee_types::ShortAddress;

    const PAN: PanId = PanId(0x1a62);
    const US: u16 = 0x0000;
    const CHILD: u64 = 0xa4c1_0000_0000_0042;
    const CHILD_SHORT: u16 = 0x5c3e;

    // fails instead of hanging when the awaited indication never comes
    fn block_on<T>(future: impl Future<Output = T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut future = pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
                return value;
            }
            assert!(Instant::now() < deadline, "the future did not complete");
            yield_now();
        }
    }

    fn parent(radio: &MockRadio, pan_coordinator: bool) -> SoftMac<MockRadio, Parent> {
        let mac = SoftMac::new_parent(radio.clone());
        block_on(mac.configure(MacConfig::joined(15, PAN, ShortAddress(US)))).unwrap();
        block_on(mac.start(pan_coordinator)).unwrap();
        mac
    }

    fn us() -> Address {
        Address::Short(PAN, MacShortAddress(US))
    }

    fn child_extended() -> Address {
        Address::Extended(PAN, ExtendedAddress(CHILD))
    }

    fn child_short() -> Address {
        Address::Short(PAN, MacShortAddress(CHILD_SHORT))
    }

    fn capabilities() -> CapabilityInformation {
        CapabilityInformation {
            full_function_device: false,
            mains_power: false,
            idle_receive: false,
            frame_protection: false,
            allocate_address: true,
        }
    }

    // what the rx loop does with every frame queued so far
    fn receive_queued(mac: &SoftMac<MockRadio, Parent>) {
        let mut buf = [0u8; frame::MAX_PHY_PACKET_SIZE];
        let mut cx = Context::from_waker(Waker::noop());
        let mut receive = pin!(mac.receive(&mut buf));
        assert!(
            receive.as_mut().poll(&mut cx).is_pending(),
            "only command frames were queued"
        );
    }

    fn sent(radio: &MockRadio) -> Vec<Vec<u8>> {
        radio
            .transmissions()
            .into_iter()
            .map(|(psdu, _)| psdu)
            .collect()
    }

    fn decode(psdu: &[u8]) -> Frame<'_> {
        psdu.read_with(&mut 0, FooterMode::None).unwrap()
    }

    #[test]
    fn a_beacon_request_is_ignored_until_started() {
        let radio = MockRadio::acking();
        let mac = SoftMac::new_parent(radio.clone());
        block_on(mac.configure(MacConfig::joined(15, PAN, ShortAddress(US)))).unwrap();

        radio.queue_beacon_request();
        receive_queued(&mac);

        assert!(sent(&radio).is_empty());
    }

    #[test]
    fn a_beacon_request_is_answered_with_a_beacon_carrying_the_payload() {
        let radio = MockRadio::acking();
        let mac = parent(&radio, true);
        block_on(mac.set_association_permit(true)).unwrap();
        block_on(mac.set_beacon_payload(&[0x00, 0x22, 0x84])).unwrap();

        radio.queue_beacon_request();
        receive_queued(&mac);

        let sent = sent(&radio);
        assert_eq!(sent.len(), 1);
        let beacon = decode(&sent[0]);
        assert_eq!(beacon.header.source, Some(us()));
        assert_eq!(beacon.header.destination, None);
        let FrameContent::Beacon(content) = beacon.content else {
            panic!("expected a beacon, got {:?}", beacon.content);
        };
        assert!(content.superframe_spec.pan_coordinator);
        assert!(content.superframe_spec.association_permit);
        assert_eq!(beacon.payload, &[0x00, 0x22, 0x84]);
    }

    #[test]
    fn start_needs_a_short_address() {
        let mac = SoftMac::new_parent(MockRadio::acking());
        let error = block_on(mac.start(false)).unwrap_err();
        assert!(
            matches!(error, ParentError::NoShortAddress),
            "got {error:?}"
        );
    }

    #[test]
    fn an_association_request_is_ignored_while_association_is_not_permitted() {
        let radio = MockRadio::acking();
        let mac = parent(&radio, true);

        radio.queue_association_request(CHILD, us(), capabilities());
        receive_queued(&mac);

        assert!(
            block_on(mac.state.lock())
                .unwrap()
                .role
                .indications
                .is_empty()
        );
    }

    #[test]
    fn an_association_is_indicated_and_its_response_served_on_the_childs_poll() {
        let radio = MockRadio::acking();
        let mac = parent(&radio, true);
        block_on(mac.set_association_permit(true)).unwrap();

        radio.queue_association_request(CHILD, us(), capabilities());
        receive_queued(&mac);
        assert_eq!(
            block_on(mac.next_indication()).unwrap(),
            ParentIndication::Associate {
                device: ExtendedAddress(CHILD),
                capabilities: capabilities(),
            }
        );

        block_on(mac.associate_response(
            ExtendedAddress(CHILD),
            MacShortAddress(CHILD_SHORT),
            AssociationStatus::Successful,
        ))
        .unwrap();
        assert_eq!(radio.frame_pending(), [DeviceAddress::Extended(CHILD)]);
        assert!(sent(&radio).is_empty(), "held until the child polls");

        radio.queue_data_request(child_extended(), Some(us()));
        receive_queued(&mac);

        let sent = sent(&radio);
        assert_eq!(sent.len(), 1);
        let response = decode(&sent[0]);
        assert_eq!(response.header.destination, Some(child_extended()));
        assert_eq!(
            response.header.source,
            Some(Address::Extended(PAN, ExtendedAddress(MOCK_IEEE_ADDRESS)))
        );
        assert!(response.header.ack_request);
        assert_eq!(
            response.content,
            FrameContent::Command(Command::AssociationResponse(
                MacShortAddress(CHILD_SHORT),
                AssociationStatus::Successful
            ))
        );
        assert!(radio.frame_pending().is_empty());
        assert_eq!(
            block_on(mac.next_indication()).unwrap(),
            ParentIndication::CommStatus {
                device: DeviceAddress::Extended(CHILD),
                status: TransactionStatus::Success,
            }
        );
    }

    #[test]
    fn a_childs_frames_go_out_in_order_and_announce_the_ones_still_held() {
        let radio = MockRadio::acking();
        let mac = parent(&radio, false);
        block_on(mac.transmit_indirect(child_short(), b"one", 1)).unwrap();
        block_on(mac.transmit_indirect(child_short(), b"two", 2)).unwrap();

        radio.queue_data_request(child_short(), Some(us()));
        receive_queued(&mac);
        radio.queue_data_request(child_short(), Some(us()));
        receive_queued(&mac);

        let sent = sent(&radio);
        let frames: Vec<_> = sent.iter().map(|psdu| decode(psdu)).collect();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].payload, b"one");
        assert!(frames[0].header.frame_pending, "a second frame is held");
        assert_eq!(frames[1].payload, b"two");
        assert!(!frames[1].header.frame_pending);
        assert!(radio.frame_pending().is_empty());
        for handle in [1, 2] {
            assert_eq!(
                block_on(mac.next_indication()).unwrap(),
                ParentIndication::DataConfirm {
                    handle,
                    status: TransactionStatus::Success,
                }
            );
        }
    }

    #[test]
    fn a_poll_from_another_device_gets_nothing() {
        let radio = MockRadio::acking();
        let mac = parent(&radio, false);
        block_on(mac.transmit_indirect(child_short(), b"one", 1)).unwrap();

        radio.queue_data_request(Address::Short(PAN, MacShortAddress(0x7777)), Some(us()));
        receive_queued(&mac);

        assert!(sent(&radio).is_empty());
        assert_eq!(radio.frame_pending(), [DeviceAddress::Short(CHILD_SHORT)]);
    }

    #[test]
    fn a_transaction_nobody_polls_for_expires() {
        let radio = MockRadio::acking();
        let mac = parent(&radio, false);
        block_on(mac.transmit_indirect(child_short(), b"late", 7)).unwrap();

        radio.advance_clock(TRANSACTION_PERSISTENCE_US);
        assert_eq!(
            block_on(mac.next_indication()).unwrap(),
            ParentIndication::DataConfirm {
                handle: 7,
                status: TransactionStatus::Expired,
            }
        );
        assert!(radio.frame_pending().is_empty());

        radio.queue_data_request(child_short(), Some(us()));
        receive_queued(&mac);
        assert!(sent(&radio).is_empty());
    }

    #[test]
    fn an_expired_transaction_is_not_served_before_it_is_reported() {
        let radio = MockRadio::acking();
        let mac = parent(&radio, false);
        block_on(mac.transmit_indirect(child_short(), b"late", 7)).unwrap();

        radio.advance_clock(TRANSACTION_PERSISTENCE_US);
        radio.queue_data_request(child_short(), Some(us()));
        receive_queued(&mac);

        assert!(sent(&radio).is_empty());
    }

    #[test]
    fn an_unacknowledged_frame_is_dropped_and_reported() {
        // 7.5.5
        let radio = MockRadio::silent();
        let mac = parent(&radio, false);
        block_on(mac.transmit_indirect(child_short(), b"one", 3)).unwrap();

        radio.queue_data_request(child_short(), Some(us()));
        receive_queued(&mac);

        assert_eq!(
            block_on(mac.next_indication()).unwrap(),
            ParentIndication::DataConfirm {
                handle: 3,
                status: TransactionStatus::NoAck,
            }
        );
        assert!(radio.frame_pending().is_empty());
    }

    #[test]
    fn transactions_beyond_capacity_overflow() {
        let radio = MockRadio::acking();
        let mac = parent(&radio, false);
        for handle in 0..MAX_TRANSACTIONS as u8 {
            block_on(mac.transmit_indirect(child_short(), b"x", handle)).unwrap();
        }

        let error = block_on(mac.transmit_indirect(child_short(), b"x", 99)).unwrap_err();
        assert!(
            matches!(error, ParentError::TransactionOverflow),
            "got {error:?}"
        );
    }

    #[test]
    fn the_pan_coordinator_serves_a_poll_without_a_destination() {
        // 7.5.6.2, 7.5.6.3
        let radio = MockRadio::with_outcomes(&[TxOutcome {
            acked: true,
            frame_pending: false,
        }]);
        let mac = parent(&radio, true);
        block_on(mac.transmit_indirect(child_short(), b"one", 1)).unwrap();

        radio.queue_data_request(child_short(), None);
        receive_queued(&mac);

        assert_eq!(sent(&radio).len(), 1);
        assert!(radio.pan_coordinator());
    }

    #[test]
    fn a_router_ignores_a_poll_without_a_destination() {
        let radio = MockRadio::acking();
        let mac = parent(&radio, false);
        block_on(mac.transmit_indirect(child_short(), b"one", 1)).unwrap();

        radio.queue_data_request(child_short(), None);
        receive_queued(&mac);

        assert!(sent(&radio).is_empty());
    }
}
