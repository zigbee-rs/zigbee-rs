//! The MLME: the MAC management entity, over any [`RadioDriver`].
//!
//! Everything in IEEE 802.15.4 that does not depend on the radio: the MAC
//! attributes and constants of clause 7, and the state machine that drives
//! them — how a scan sequences its beacon requests, how an association retries
//! and falls back to polling, when a poll gives up, how a transmission counts
//! retransmissions. One copy, whatever the chip.
use core::ops::Range;
use core::sync::atomic::AtomicU32;
use core::sync::atomic::Ordering;

use byte::BytesExt;
use embedded_hal_async::delay::DelayNs;
use ieee802154::mac::Address;
use ieee802154::mac::ExtendedAddress;
use ieee802154::mac::FooterMode;
use ieee802154::mac::Frame;
use ieee802154::mac::FrameContent;
use ieee802154::mac::PanId;
use ieee802154::mac::beacon::SuperframeSpecification;
use ieee802154::mac::command::AssociationStatus;
use ieee802154::mac::command::CapabilityInformation;
use ieee802154::mac::command::Command;
use thiserror::Error;
use zigbee_macros::impl_byte;
use zigbee_types::ByteArray;
use zigbee_types::IeeeAddress;
use zigbee_types::ShortAddress;
use zigbee_types::select;

use crate::fair_mutex::FairMutex;
use crate::fair_mutex::FairMutexGuard;
use crate::frame;
use crate::radio::AckRequest;
use crate::radio::RadioDriver;

pub const MAX_IEEE802154_CHANNELS: usize = 27;

pub const MAX_PAN_DESCRIPTOR_SIZE: usize = 27;

pub const A_BASE_SLOT_DURATION: u32 = 60;
pub const A_NUM_SUPER_FRAME_SLOTS: u32 = 16;
pub const A_BASE_SUPER_FRAME_DURATION: u32 = A_BASE_SLOT_DURATION * A_NUM_SUPER_FRAME_SLOTS;

/// The maximum time, in symbols, a device shall wait for a response command
/// to be available following a request command. See IEEE 802.15.4-2003 7.4.2.
/// aResponseWaitTime = 32 * aBaseSuperframeDuration = 32 * 960 = 30720 symbols.
pub const A_RESPONSE_WAIT_TIME: u32 = 32 * A_BASE_SUPER_FRAME_DURATION;

/// The maximum number of retries allowed after a transmission failure (i.e. a
/// missing acknowledgment). See IEEE 802.15.4-2003 7.4.2 (aMaxFrameRetries).
pub const A_MAX_FRAME_RETRIES: u8 = 3;

/// The maximum time, in symbols, to wait for a frame intended as a response to
/// a data request frame. See IEEE 802.15.4-2003 7.4.1 (aMaxFrameResponseTime).
pub const A_MAX_FRAME_RESPONSE_TIME: u32 = 1220;

/// MAC attributes the network layer programs (see [`Mlme::configure`]).
///
/// Every field is optional: `None` leaves that attribute as the implementation
/// has it, so a caller only states what it actually knows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct MacConfig {
    /// `phyCurrentChannel`: the channel the network operates on.
    pub channel: Option<u8>,
    /// `macPANId` of that network.
    // `ieee802154` implements no `defmt::Format`, so its types ride along via
    // `Debug` wherever they are a field of ours
    #[cfg_attr(feature = "defmt", defmt(Debug2Format))]
    pub pan_id: Option<PanId>,
    /// `macShortAddress` assigned to this device.
    pub short_address: Option<ShortAddress>,
    /// `macPromiscuousMode` (7.4.2): pass every frame up instead of filtering
    /// on the addresses above.
    pub promiscuous: Option<bool>,
    /// Acknowledge received frames that request it (7.5.6.4).
    pub auto_ack_rx: Option<bool>,
    /// Wait for the acknowledgement of transmitted frames that request it.
    pub auto_ack_tx: Option<bool>,
    /// Keep the receiver on while idle (`macRxOnWhenIdle`, IEEE 802.15.4
    /// 7.4.2).
    pub rx_on_when_idle: Option<bool>,
}

impl MacConfig {
    /// Attributes of a device operating as a member of a network: filtering on
    /// its addresses, acknowledging and expecting acknowledgements.
    pub fn joined(channel: u8, pan_id: PanId, short_address: ShortAddress) -> Self {
        Self {
            channel: Some(channel),
            pan_id: Some(pan_id),
            short_address: Some(short_address),
            promiscuous: Some(false),
            auto_ack_rx: Some(true),
            auto_ack_tx: Some(true),
            rx_on_when_idle: None,
        }
    }
}

impl MacConfig {
    /// Tune the radio to a channel, leaving the addressing attributes alone.
    pub fn channel(channel: u8) -> Self {
        Self {
            channel: Some(channel),
            ..Self::default()
        }
    }

    /// Set only `macRxOnWhenIdle`.
    pub fn rx_on_when_idle(on: bool) -> Self {
        Self {
            rx_on_when_idle: Some(on),
            ..Self::default()
        }
    }

    /// Apply an assigned short address, leaving channel and PAN id alone.
    pub fn short_address(address: ShortAddress) -> Self {
        Self {
            short_address: Some(address),
            ..Self::default()
        }
    }
}

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct AssociationResponse {
    pub device_address: IeeeAddress,
    pub association_address: ShortAddress,
    #[cfg_attr(feature = "defmt", defmt(Debug2Format))]
    pub status: AssociationStatus,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ScanType {
    Ed,
    Active,
    Passive,
    Orphan,
}

#[derive(Debug, Error)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum MacError {
    #[error("no beacons received")]
    NoBeacon,
    #[error("invalid scan parameters")]
    InvalidScanParams,
    // `byte::Error` has no `defmt::Format`, so it rides along via `Debug`
    #[error("read error")]
    ReadError(#[cfg_attr(feature = "defmt", defmt(Debug2Format))] byte::Error),
    #[error("invalid frame")]
    InvalidFrame(#[cfg_attr(feature = "defmt", defmt(Debug2Format))] byte::Error),
    #[error("no data available from coordinator")]
    NoData,
    #[error("no acknowledgment received")]
    NoAck,
    #[error("transmit failed (no ack, channel busy or coex abort)")]
    TxFailed,
    #[error("transmit-done signal timed out")]
    TxTimeout,
    #[cfg(feature = "esp")]
    #[error("radio error")]
    RadioError(
        #[from]
        #[cfg_attr(feature = "defmt", defmt(Debug2Format))]
        esp_radio::ieee802154::Ieee802154Error,
    ),
    #[error("frame too long for the radio")]
    FrameTooLong,
    /// A driver error with no typed variant of its own: an out-of-tree backend
    /// names itself in the message, which the MAC only ever reports.
    #[error("radio driver error: {0}")]
    Radio(&'static str),
    // the radio lock belongs to the MLME state machine, not to a backend
    #[error("timed out waiting for the radio (held by another MAC operation)")]
    RadioLockTimeout,
    #[error("radio lock wait queue full (too many concurrent MAC operations)")]
    RadioLockQueueFull,
}

impl From<byte::Error> for MacError {
    fn from(e: byte::Error) -> Self {
        Self::InvalidFrame(e)
    }
}

#[cfg(feature = "alloc")]
pub type PanDescriptorList = alloc::vec::Vec<PanDescriptor>;
#[cfg(not(feature = "alloc"))]
pub type PanDescriptorList = heapless::Vec<PanDescriptor, MAX_PAN_DESCRIPTOR_SIZE>;

/// Appends a descriptor, reporting whether it fit.
///
/// The two list types disagree about `push`: the heapless one refuses when
/// full, the `alloc` one grows. Bounding both at `MAX_PAN_DESCRIPTOR_SIZE`
/// keeps a scan in a dense environment from growing without limit and makes
/// every backend behave alike.
pub(crate) fn push_pan_descriptor(list: &mut PanDescriptorList, descriptor: PanDescriptor) -> bool {
    if list.len() >= MAX_PAN_DESCRIPTOR_SIZE {
        return false;
    }
    #[cfg(feature = "alloc")]
    {
        list.push(descriptor);
        true
    }
    #[cfg(not(feature = "alloc"))]
    {
        list.push(descriptor).is_ok()
    }
}

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ScanResult {
    pub scan_type: ScanType,
    pub pan_descriptor: PanDescriptorList,
}

#[non_exhaustive]
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct PanDescriptor {
    pub channel: u8,
    pub coord_addr_mode: u8,
    pub coord_pan_id: ShortAddress,
    #[cfg_attr(feature = "defmt", defmt(Debug2Format))]
    pub coord_address: Address,
    #[cfg_attr(feature = "defmt", defmt(Debug2Format))]
    pub superframe_spec: SuperframeSpecification,
    // TODO: gts_permit, timestamp, acl_entry, security_failure
    pub link_quality: u8,
    pub security_use: bool,
    pub zigbee_beacon: ZigbeeBeacon,
}

impl_byte! {
    #[derive(Debug)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct ZigbeeBeacon {
        pub protocol_id: u8,
        pub stack_profile: StackProfile,
        pub extended_pan_id: IeeeAddress,
        pub tx_offset: ByteArray<3>,
        pub update_id: u8,
    }
}

impl_byte! {
    /// Stack Profile field
    ///
    /// See Zigbee specification Annex D for bit field layout.
    #[derive(Clone, Copy, Eq, PartialEq)]
    pub struct StackProfile(pub u16);
}

impl core::fmt::Debug for StackProfile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StackProfile")
            .field("stack_profile", &self.stack_profile())
            .field("protocol_version", &self.protocol_version())
            .field("router_capacity", &self.router_capacity())
            .field("device_depth", &self.device_depth())
            .field("end_device_capacity", &self.end_device_capacity())
            .finish()
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for StackProfile {
    fn format(&self, f: defmt::Formatter<'_>) {
        defmt::write!(
            f,
            "StackProfile {{ stack_profile: {}, protocol_version: {}, router_capacity: {}, device_depth: {}, end_device_capacity: {} }}",
            self.stack_profile(),
            self.protocol_version(),
            self.router_capacity(),
            self.device_depth(),
            self.end_device_capacity()
        );
    }
}

impl StackProfile {
    /// Stack profile value
    pub fn stack_profile(&self) -> u8 {
        ((self.0 & mask::STACK_PROFILE) >> offset::STACK_PROFILE) as u8
    }

    /// Sets the stack profile value
    #[must_use]
    pub fn set_stack_profile(mut self, value: u8) -> Self {
        self.0 = (self.0 & !mask::STACK_PROFILE)
            | ((value as u16 & (mask::STACK_PROFILE >> offset::STACK_PROFILE))
                << offset::STACK_PROFILE);
        self
    }

    /// Protocol version
    pub fn protocol_version(&self) -> u8 {
        ((self.0 & mask::PROTOCOL_VERSION) >> offset::PROTOCOL_VERSION) as u8
    }

    /// Sets the protocol version
    #[must_use]
    pub fn set_protocol_version(mut self, value: u8) -> Self {
        self.0 = (self.0 & !mask::PROTOCOL_VERSION)
            | ((value as u16 & (mask::PROTOCOL_VERSION >> offset::PROTOCOL_VERSION))
                << offset::PROTOCOL_VERSION);
        self
    }

    /// Route capacity flag
    pub fn router_capacity(&self) -> bool {
        ((self.0 & mask::ROUTER_CAPACITY) >> offset::ROUTER_CAPACITY) != 0
    }

    /// Sets the route capacity flag
    #[must_use]
    pub fn set_router_capacity(mut self, value: bool) -> Self {
        self.0 = (self.0 & !mask::ROUTER_CAPACITY) | (u16::from(value) << offset::ROUTER_CAPACITY);
        self
    }

    /// Device depth
    pub fn device_depth(&self) -> u8 {
        ((self.0 & mask::DEVICE_DEPTH) >> offset::DEVICE_DEPTH) as u8
    }

    /// Sets the device depth
    #[must_use]
    pub fn set_device_depth(mut self, value: u8) -> Self {
        self.0 = (self.0 & !mask::DEVICE_DEPTH)
            | ((value as u16 & (mask::DEVICE_DEPTH >> offset::DEVICE_DEPTH))
                << offset::DEVICE_DEPTH);
        self
    }

    /// End device capacity flag
    pub fn end_device_capacity(&self) -> bool {
        ((self.0 & mask::END_DEVICE_CAPACITY) >> offset::END_DEVICE_CAPACITY) != 0
    }

    /// Sets the end device capacity flag
    #[must_use]
    pub fn set_end_device_capacity(mut self, value: bool) -> Self {
        self.0 = (self.0 & !mask::END_DEVICE_CAPACITY)
            | (u16::from(value) << offset::END_DEVICE_CAPACITY);
        self
    }
}

mod offset {
    pub const STACK_PROFILE: u16 = 0;
    pub const PROTOCOL_VERSION: u16 = 4;
    pub const ROUTER_CAPACITY: u16 = 10;
    pub const DEVICE_DEPTH: u16 = 11;
    pub const END_DEVICE_CAPACITY: u16 = 15;
}

mod mask {
    // stack_profile: bits 0-3 (4 bits)
    pub const STACK_PROFILE: u16 = 0x0F;
    // protocol_version: bits 4-7 (4 bits)
    pub const PROTOCOL_VERSION: u16 = 0xF0;
    // route_capacity: bit 10 (1 bit)
    pub const ROUTER_CAPACITY: u16 = 0x400;
    // device_depth: bits 11-14 (4 bits)
    pub const DEVICE_DEPTH: u16 = 0x7800;
    // end_device_capacity: bit 15 (1 bit)
    pub const END_DEVICE_CAPACITY: u16 = 0x8000;
}
/// Retries of the whole handshake (7.5.3.1), as distinct from
/// `aMaxFrameRetries`: a parent that acknowledges the request and then fails
/// to answer has nothing buffered, so the request itself must go again.
const ASSOCIATE_REQUEST_RETRIES: u8 = 3;

/// Data requests sent per association attempt before giving up on it.
const ASSOCIATE_POLL_RETRIES: u8 = 5;

/// How long to wait for the radio before reporting [`MacError::RadioLockTimeout`].
const RADIO_LOCK_TIMEOUT_MS: u64 = 5_000;

/// How long [`Mlme::receive`] holds the radio before releasing and looping, so
/// an idle receive task cannot starve a transmit. Safe because `receive` is
/// cancellation-safe; costs up to this much transmit latency.
const RECEIVE_SLICE_MS: u64 = 50;

/// The radio plus the MAC state that goes with it, behind one lock.
struct State<R: RadioDriver> {
    radio: R,
    /// A clone of the MAC's, so a timeout can be raced inside the lock too.
    delay: R::Delay,
    seq: frame::SeqNumber,
    /// The assigned `macShortAddress`, remembered because the filter it was
    /// written to cannot be read back.
    short_address: Option<u16>,
    ieee_address: u64,
}

/// The MAC sublayer management entity, over any [`RadioDriver`].
///
/// The radio sits behind a fair async mutex, so the trait's `&self` methods can
/// run concurrently from a receive task and a transmit path. The address and
/// RNG state stay outside the lock, because their accessors must not block.
pub struct Mlme<R: RadioDriver> {
    state: FairMutex<State<R>>,
    /// Outside the lock: a timeout has to run while another task holds the
    /// radio, which is exactly when the lock times out.
    delay: R::Delay,
    ieee_address: u64,
    rng: AtomicU32,
}

impl<R: RadioDriver> Mlme<R> {
    /// Takes ownership of an initialised radio, reading its EUI-64 and a
    /// seed for [`Mlme::random_u32`] once.
    pub fn new(mut radio: R) -> Self {
        let ieee_address = radio.ieee_address();
        let delay = radio.delay();
        let seed = radio.random_u32();
        // a zero seed would leave xorshift stuck at zero forever
        let seed = if seed == 0 { 0x9e37_79b9 } else { seed };

        Self {
            state: FairMutex::new(State {
                radio,
                delay: delay.clone(),
                seq: frame::SeqNumber::new(seed as u8),
                short_address: None,
                ieee_address,
            }),
            delay,
            ieee_address,
            rng: AtomicU32::new(seed),
        }
    }

    /// A timeout that keeps running while another task holds the radio.
    async fn wait_ms(&self, ms: u64) {
        let mut delay = self.delay.clone();
        delay.delay_ms(u32::try_from(ms).unwrap_or(u32::MAX)).await;
    }

    async fn lock(&self) -> Result<FairMutexGuard<'_, State<R>>, MacError> {
        select! {
            () = self.wait_ms(RADIO_LOCK_TIMEOUT_MS) => Err(MacError::RadioLockTimeout),
            guard = self.state.lock() => guard.map_err(|_| {
                defmt_or_log::warn!("[MAC] radio lock queue full");
                MacError::RadioLockQueueFull
            }),
        }
    }

    async fn receive_data(&self, buf: &mut [u8]) -> Result<(usize, u8), MacError> {
        loop {
            {
                let mut state = self.lock().await?;
                if let Some(received) = state.recv_data(RECEIVE_SLICE_MS * 1000, buf).await? {
                    return Ok(received);
                }
            }
            // yield, so a waiter queued behind us actually gets the lock
            self.wait_ms(1).await;
        }
    }
}

impl<R: RadioDriver> State<R> {
    /// The address this device puts in a frame it sends.
    fn source_address(&self, pan_id: PanId) -> Address {
        frame::source_address(
            pan_id,
            self.short_address,
            ExtendedAddress(self.ieee_address),
        )
    }

    fn radio_err(e: R::Error) -> MacError {
        e.into()
    }

    /// Retransmits up to `aMaxFrameRetries` times (7.5.6.4), returning the
    /// acknowledgement's frame-pending bit (7.5.6.3).
    async fn transmit_acked(&mut self, psdu: &[u8]) -> Result<bool, MacError> {
        for _ in 0..=A_MAX_FRAME_RETRIES {
            let outcome = self
                .radio
                .transmit(psdu, AckRequest::Expected)
                .await
                .map_err(Self::radio_err)?;
            if outcome.acked {
                return Ok(outcome.frame_pending);
            }
            defmt_or_log::debug!("[MLME] frame not acked, retrying");
        }
        Err(MacError::NoAck)
    }

    /// Transmit without expecting an acknowledgement, for broadcasts
    /// (IEEE 802.15.4 7.2.1.1.2).
    async fn transmit_unacked(&mut self, psdu: &[u8]) -> Result<(), MacError> {
        self.radio
            .transmit(psdu, AckRequest::None)
            .await
            .map(|_| ())
            .map_err(Self::radio_err)
    }

    /// Wait up to `timeout_us` for a frame `f` accepts, dropping anything else.
    ///
    /// Returns `Ok(None)` on timeout.
    async fn recv_matching<T>(
        &mut self,
        timeout_us: u64,
        mut f: impl FnMut(&Frame<'_>, u8) -> Option<T>,
    ) -> Result<Option<T>, MacError> {
        let mut psdu = [0u8; frame::MAX_PHY_PACKET_SIZE];
        // cloned before the radio is borrowed, so the two borrows stay disjoint
        let mut timer = self.delay.clone();
        let timeout = timer.delay_us(u32::try_from(timeout_us).unwrap_or(u32::MAX));
        let radio = &mut self.radio;
        let receive = async {
            loop {
                let meta = radio
                    .receive(&mut psdu)
                    .await
                    .map_err(|e: R::Error| e.into())?;
                // a frame the filter let through but that will not parse is not
                // the frame being waited for; keep waiting rather than failing
                let Ok(decoded) = psdu[..meta.len].read_with::<Frame<'_>>(&mut 0, FooterMode::None)
                else {
                    defmt_or_log::debug!("[MAC] undecodable frame, len={}", meta.len);
                    continue;
                };
                if let Some(found) = f(&decoded, meta.lqi) {
                    return Ok::<_, MacError>(Some(found));
                }
            }
        };
        select! {
            () = timeout => Ok(None),
            result = receive => result,
        }
    }

    /// `unicast_only` skips broadcasts, so ambient traffic cannot shadow an
    /// indirect (poll) response, which is never one.
    async fn recv_data_frame(
        &mut self,
        timeout_us: u64,
        unicast_only: bool,
        buf: &mut [u8],
    ) -> Result<Option<(usize, u8)>, MacError> {
        let mut out = None;
        let found = self
            .recv_matching(timeout_us, |decoded, lqi| {
                if unicast_only && frame::is_broadcast_destination(decoded.header.destination) {
                    return None;
                }
                frame::copy_data_payload(&decoded.content, decoded.payload, lqi, buf)
                    .map(|data| out = Some(data))
            })
            .await?;
        Ok(found.and(out))
    }

    async fn recv_data(
        &mut self,
        timeout_us: u64,
        buf: &mut [u8],
    ) -> Result<Option<(usize, u8)>, MacError> {
        self.recv_data_frame(timeout_us, false, buf).await
    }

    async fn scan_channel_active(
        &mut self,
        channel: u8,
        duration: u8,
        found: &mut PanDescriptorList,
    ) -> Result<(), MacError> {
        self.radio.set_channel(channel);
        self.radio.set_promiscuous(false);

        // the driver computes or overwrites the FCS, so it gets only what was
        // written; the beacon request is a broadcast, so nothing acknowledges it
        let (request, written) = frame::beacon_request(self.seq.next());
        if let Err(e) = self.transmit_unacked(&request[..written]).await {
            defmt_or_log::error!("[MLME-SCAN] error transmitting beacon request: {}", e);
            return Ok(());
        }

        let window_us = u64::from(frame::scan_duration_max_us(duration));
        defmt_or_log::debug!(
            "[MLME-SCAN] beacon request sent on channel {}, listening {}us",
            channel,
            window_us
        );

        let mut timer = self.delay.clone();
        let deadline = timer.delay_us(u32::try_from(window_us).unwrap_or(u32::MAX));
        let collect = async {
            loop {
                let found_one = self
                    .recv_matching(window_us, |decoded, lqi| match &decoded.content {
                        FrameContent::Beacon(beacon) => frame::pan_descriptor(
                            &decoded.header,
                            beacon,
                            decoded.payload,
                            channel,
                            lqi,
                        ),
                        _ => None,
                    })
                    .await?;
                let Some(descriptor) = found_one else {
                    return Ok::<_, MacError>(());
                };
                if !push_pan_descriptor(found, descriptor) {
                    return Ok(());
                }
            }
        };
        select! {
            () = deadline => Ok(()),
            result = collect => result,
        }
    }

    async fn scan_network(
        &mut self,
        scan_type: ScanType,
        channels: Range<u8>,
        duration: u8,
    ) -> Result<ScanResult, MacError> {
        if !matches!(scan_type, ScanType::Active) {
            return Err(MacError::InvalidScanParams);
        }

        defmt_or_log::debug!("[MLME-SCAN] start scan");
        self.radio.set_rx_when_idle(true);

        let mut found = PanDescriptorList::new();
        for channel in channels {
            if usize::from(channel) >= MAX_IEEE802154_CHANNELS {
                continue;
            }
            if let Err(e) = self
                .scan_channel_active(channel, duration, &mut found)
                .await
            {
                defmt_or_log::error!("[MLME-SCAN] error on channel {}: {}", channel, e);
            }
        }

        defmt_or_log::debug!("[MLME-SCAN] success, {} descriptors", found.len());
        Ok(ScanResult {
            scan_type,
            pan_descriptor: found,
        })
    }

    async fn associate(
        &mut self,
        channel: u8,
        dest: Address,
        capabilities: CapabilityInformation,
    ) -> Result<AssociationResponse, MacError> {
        // filter on this device's addresses so the association response, an
        // indirect transmission addressed to the extended address, is
        // acknowledged (7.5.6.4)
        self.radio.set_channel(channel);
        self.radio.set_pan_id(Some(dest.pan_id().0));
        self.radio.set_short_address(None);
        self.radio.set_promiscuous(false);
        // receiver on for the whole handshake, whatever macRxOnWhenIdle says
        self.radio.set_rx_when_idle(true);
        self.short_address = None;

        // 7.3.1.1: the source PAN is the broadcast PAN and the source is the
        // extended address, no short address being assigned yet
        let source = Address::Extended(PanId::broadcast(), ExtendedAddress(self.ieee_address));
        let timeout_us = u64::from(A_RESPONSE_WAIT_TIME) * 16;

        // an unacknowledged request leaves the parent with nothing to buffer,
        // so each round sends it again. Within a round, listen first in case
        // the parent answers directly, then poll for indirect delivery
        let mut response = None;
        'association: for _ in 0..ASSOCIATE_REQUEST_RETRIES {
            let (request, written) =
                frame::association_request(self.seq.next(), dest, Some(source), capabilities)?;
            match self.transmit_acked(&request[..written]).await {
                Ok(pending) => {
                    defmt_or_log::debug!("[MLME-ASSOCIATE] request acked, pending={}", pending);
                }
                Err(MacError::NoAck) => {
                    defmt_or_log::debug!("[MLME-ASSOCIATE] request not acked, retrying");
                    continue;
                }
                Err(e) => return Err(e),
            }

            if let Some(r) = self.recv_association_response(timeout_us).await? {
                response = Some(r);
                break 'association;
            }

            for _ in 0..ASSOCIATE_POLL_RETRIES {
                let source = self.source_address(dest.pan_id());
                let (poll, written) = frame::data_request(self.seq.next(), dest, source)?;
                match self.transmit_acked(&poll[..written]).await {
                    Ok(_) | Err(MacError::NoAck) => {}
                    Err(e) => return Err(e),
                }
                if let Some(r) = self.recv_association_response(timeout_us).await? {
                    response = Some(r);
                    break 'association;
                }
            }
        }
        let response = response.ok_or(MacError::NoData)?;

        defmt_or_log::debug!(
            "[MLME-ASSOCIATE] success, short_addr={}",
            response.association_address.0
        );

        // program the assigned short address so the filter accepts unicasts
        let short = response.association_address.0;
        self.radio.set_short_address(Some(short));
        self.short_address = Some(short);

        Ok(response)
    }

    async fn recv_association_response(
        &mut self,
        timeout_us: u64,
    ) -> Result<Option<AssociationResponse>, MacError> {
        let ieee_address = self.ieee_address;
        self.recv_matching(timeout_us, |decoded, _| match decoded.content {
            FrameContent::Command(Command::AssociationResponse(short_addr, status)) => {
                Some(AssociationResponse {
                    device_address: IeeeAddress(ieee_address),
                    association_address: ShortAddress(short_addr.0),
                    status,
                })
            }
            _ => None,
        })
        .await
    }

    async fn poll_data(
        &mut self,
        coord_address: Address,
        buf: &mut [u8],
    ) -> Result<(usize, u8), MacError> {
        let source = self.source_address(coord_address.pan_id());
        let (poll, written) = frame::data_request(self.seq.next(), coord_address, source)?;

        if !self.transmit_acked(&poll[..written]).await? {
            // frame-pending clear in the acknowledgement means no data (7.5.6.3)
            defmt_or_log::trace!("[MLME-POLL] no data");
            return Err(MacError::NoData);
        }

        let timeout_us = u64::from(A_MAX_FRAME_RESPONSE_TIME) * 16;
        match self.recv_data_frame(timeout_us, true, buf).await? {
            None | Some((0, _)) => {
                defmt_or_log::trace!("[MLME-POLL] no data");
                Err(MacError::NoData)
            }
            Some((len, lqi)) => {
                defmt_or_log::trace!("[MLME-POLL] rx data len={}", len);
                Ok((len, lqi))
            }
        }
    }

    async fn transmit_data(&mut self, dest: Address, payload: &[u8]) -> Result<(), MacError> {
        let is_broadcast = frame::is_broadcast(dest);
        let dest = if is_broadcast {
            frame::broadcast_destination(dest)
        } else {
            dest
        };
        let source = Some(self.source_address(dest.pan_id()));

        let mut buf = [0u8; frame::MAX_PHY_PACKET_SIZE];
        let written = frame::data(self.seq.next(), dest, source, payload, &mut buf)?;

        if is_broadcast {
            self.transmit_unacked(&buf[..written]).await?;
        } else {
            self.transmit_acked(&buf[..written]).await?;
        }
        defmt_or_log::trace!("[MLME] tx data, len={}", written);

        Ok(())
    }

    fn configure(&mut self, config: MacConfig) {
        if let Some(channel) = config.channel {
            self.radio.set_channel(channel);
        }
        if let Some(pan_id) = config.pan_id {
            self.radio.set_pan_id(Some(pan_id.0));
        }
        if let Some(short_address) = config.short_address {
            self.radio.set_short_address(Some(short_address.0));
            self.short_address = Some(short_address.0);
        }
        if let Some(promiscuous) = config.promiscuous {
            self.radio.set_promiscuous(promiscuous);
        }
        if let Some(on) = config.rx_on_when_idle {
            self.radio.set_rx_when_idle(on);
            if !on {
                self.radio.sleep();
            }
        }
        // auto_ack_rx / auto_ack_tx are not passed down: a radio always
        // acknowledges what asks for it, and `AckRequest` already says per
        // frame whether to wait
    }
}

/// The MLME service, as the layers above consume it.
///
/// Every method takes `&self`: the radio is a single shared resource behind
/// this type's own mutex, so the stack holds the MAC by shared reference and
/// drives receive and transmit concurrently from separate tasks.
impl<R: RadioDriver> Mlme<R> {
    /// The device's IEEE (extended) address, as the radio reported it.
    pub fn ieee_address(&self) -> IeeeAddress {
        IeeeAddress(self.ieee_address)
    }

    /// MLME-SET.request of the addressing attributes (7.4.2) and the
    /// operating channel.
    ///
    /// Applies what the network layer knows about this device, so the hardware
    /// filter accepts frames addressed to it. [`Self::associate`] already does
    /// this for an association; the NWK layer calls it when the values come
    /// from elsewhere — a rejoin response, a parent on another channel, or an
    /// information base restored after a reset (3.6.8).
    pub async fn configure(&self, config: MacConfig) {
        // this returns `()`, so `Self::lock`'s error has nowhere to go: it
        // waits without a timeout and skips the call if the queue is full
        let Ok(mut state) = self.state.lock().await else {
            defmt_or_log::error!("[MAC] radio lock queue full, skipping configure");
            return;
        };
        state.configure(config);
    }

    /// MLME-SCAN.request (7.1.11). Active scans only; any other
    /// [`ScanType`] is [`MacError::InvalidScanParams`].
    pub async fn scan_network(
        &self,
        ty: ScanType,
        channels: Range<u8>,
        duration: u8,
    ) -> Result<ScanResult, MacError> {
        self.lock()
            .await?
            .scan_network(ty, channels, duration)
            .await
    }

    /// MLME-ASSOCIATE.request and the response it waits for (7.1.3, 7.5.3.1),
    /// retrying the handshake and falling back to polling for an indirect
    /// delivery.
    pub async fn associate(
        &self,
        channel: u8,
        dest: Address,
        capabilities: CapabilityInformation,
    ) -> Result<AssociationResponse, MacError> {
        self.lock()
            .await?
            .associate(channel, dest, capabilities)
            .await
    }

    /// MLME-POLL.request plus the data reception it elicits (7.1.16.1).
    ///
    /// `Err(MacError::NoData)` when the acknowledgement has frame-pending
    /// clear or nothing arrives in time; `Err(MacError::NoAck)` when the data
    /// request itself went unacknowledged — the coordinator is unreachable
    /// rather than merely idle.
    pub async fn poll_data(
        &self,
        coord_address: Address,
        buf: &mut [u8],
    ) -> Result<(usize, u8), MacError> {
        self.lock().await?.poll_data(coord_address, buf).await
    }

    /// Wait for the next inbound data frame addressed to this device.
    ///
    /// Unlike [`Self::poll_data`] this sends nothing: it is the steady-state
    /// receive loop after joining, and relies on `macRxOnWhenIdle`.
    pub async fn receive(&self, buf: &mut [u8]) -> Result<(usize, u8), MacError> {
        let (len, lqi) = self.receive_data(buf).await?;
        defmt_or_log::trace!("[MLME] rx data, len={}", len);
        Ok((len, lqi))
    }

    /// Transmit a data frame carrying `payload` as its MAC service data unit,
    /// retransmitting a unicast per `aMaxFrameRetries` (7.5.6.4).
    pub async fn transmit_data(&self, dest: Address, payload: &[u8]) -> Result<(), MacError> {
        self.lock().await?.transmit_data(dest, payload).await
    }

    /// A non-cryptographic 32-bit value: xorshift32 seeded once from the
    /// radio, because this takes `&self` and must not block on the mutex.
    pub fn random_u32(&self) -> u32 {
        let mut x = self.rng.load(Ordering::Relaxed);
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.rng.store(x, Ordering::Relaxed);
        x
    }

    /// A non-cryptographic byte, from [`Self::random_u32`].
    pub fn random_u8(&self) -> u8 {
        (self.random_u32() & 0xff) as u8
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

    use ieee802154::mac::ShortAddress as MacShortAddress;
    use ieee802154::mac::beacon::BeaconOrder;
    use ieee802154::mac::beacon::SuperframeOrder;

    use super::*;
    use crate::mock::MOCK_IEEE_ADDRESS;
    use crate::mock::MockRadio;
    use crate::radio::TxOutcome;

    const PAN: PanId = PanId(0x1234);
    const COORD: Address = Address::Short(PAN, MacShortAddress(0x0000));

    /// Spin-polls to completion: the `embassy-time` std driver wakes timers
    /// from its own thread, so the tests need no async runtime.
    fn block_on<T>(future: impl Future<Output = T>) -> T {
        let mut future = pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
                return value;
            }
            yield_now();
        }
    }

    #[test]
    fn a_broadcast_does_not_wait_for_an_acknowledgement() {
        // 7.2.1.1.2: nothing acknowledges a broadcast, and waiting for one
        // would burn aMaxFrameRetries retransmissions of a frame that arrived
        let radio = MockRadio::acking();
        let mlme = Mlme::new(radio.clone());
        let dest = Address::Short(PAN, MacShortAddress(0xffff));
        block_on(mlme.transmit_data(dest, &[1, 2, 3])).unwrap();

        assert_eq!(radio.transmissions().len(), 1);
        assert_eq!(radio.transmissions()[0].1, AckRequest::None);
    }

    #[test]
    fn a_unicast_asks_for_an_acknowledgement() {
        let radio = MockRadio::acking();
        let mlme = Mlme::new(radio.clone());
        block_on(mlme.transmit_data(COORD, &[1, 2, 3])).unwrap();

        assert_eq!(
            radio.transmissions().len(),
            1,
            "an acked unicast is sent once"
        );
        assert_eq!(radio.transmissions()[0].1, AckRequest::Expected);
    }

    #[test]
    fn an_unacknowledged_unicast_is_retransmitted_to_the_frame_retry_limit() {
        // 7.5.6.4: aMaxFrameRetries retransmissions *after* the first attempt
        let radio = MockRadio::silent();
        let mlme = Mlme::new(radio.clone());
        let error = block_on(mlme.transmit_data(COORD, &[1, 2, 3])).unwrap_err();

        assert!(matches!(error, MacError::NoAck), "got {error:?}");
        assert_eq!(
            radio.transmissions().len(),
            usize::from(A_MAX_FRAME_RETRIES) + 1,
            "one attempt plus aMaxFrameRetries retransmissions"
        );
    }

    #[test]
    fn a_poll_gives_up_without_listening_when_frame_pending_is_clear() {
        // 7.5.6.3: frame-pending clear means the parent holds nothing, so the
        // MAC must not then sit through aMaxFrameResponseTime for nothing
        let radio = MockRadio::acking();
        let mlme = Mlme::new(radio.clone());
        let mut buf = [0u8; 64];
        let error = block_on(mlme.poll_data(COORD, &mut buf)).unwrap_err();

        assert!(matches!(error, MacError::NoData), "got {error:?}");
        assert_eq!(
            radio.transmissions().len(),
            1,
            "the data request, and nothing more"
        );
    }

    #[test]
    fn an_association_resends_the_request_when_it_goes_unacknowledged() {
        // 7.5.3.1: an unacknowledged request leaves the parent with nothing
        // buffered, so polling for a response would be pointless — the request
        // itself has to go again
        let radio = MockRadio::silent();
        let mlme = Mlme::new(radio.clone());
        let capabilities = CapabilityInformation {
            full_function_device: false,
            mains_power: false,
            idle_receive: false,
            frame_protection: false,
            allocate_address: true,
        };
        let error = block_on(mlme.associate(11, COORD, capabilities)).unwrap_err();

        assert!(matches!(error, MacError::NoData), "got {error:?}");
        let attempts =
            usize::from(ASSOCIATE_REQUEST_RETRIES) * (usize::from(A_MAX_FRAME_RETRIES) + 1);
        assert_eq!(
            radio.transmissions().len(),
            attempts,
            "each of the {ASSOCIATE_REQUEST_RETRIES} rounds exhausts its frame retries"
        );
        assert_eq!(
            radio.channel(),
            11,
            "the handshake runs on the given channel"
        );
        assert_eq!(
            radio.pan_id(),
            Some(PAN.0),
            "and filters on the parent's PAN"
        );
    }

    #[test]
    fn a_broadcast_does_not_shadow_an_indirect_response() {
        // the parent releases what it holds to a data request (7.5.6.3), but
        // the channel carries broadcasts throughout: taking the first frame to
        // arrive hands the layer above a neighbour's link status instead of the
        // response, which looks exactly like a parent that answered nothing
        let radio = MockRadio::with_outcomes(&[TxOutcome {
            acked: true,
            frame_pending: true,
        }]);
        let mlme = Mlme::new(radio.clone());
        let us = Address::Short(PAN, MacShortAddress(0x1234));
        radio.queue_data_frame(
            COORD,
            Address::Short(PAN, MacShortAddress(0xffff)),
            b"link status",
        );
        radio.queue_data_frame(COORD, us, b"held for us");

        let mut buf = [0u8; 64];
        let (len, _) = block_on(mlme.poll_data(COORD, &mut buf)).expect("the poll should deliver");

        assert_eq!(&buf[..len], b"held for us");
    }

    #[test]
    fn a_poll_passes_over_a_command_frame() {
        // only a data frame carries a payload for the layer above; an
        // association response or a beacon landing mid-poll is not one
        let radio = MockRadio::with_outcomes(&[TxOutcome {
            acked: true,
            frame_pending: true,
        }]);
        let mlme = Mlme::new(radio.clone());
        radio.queue_association_response(
            COORD,
            ExtendedAddress(MOCK_IEEE_ADDRESS),
            0x1234,
            AssociationStatus::Successful,
        );
        radio.queue_data_frame(
            COORD,
            Address::Short(PAN, MacShortAddress(0x1234)),
            b"the payload",
        );

        let mut buf = [0u8; 64];
        let (len, _) = block_on(mlme.poll_data(COORD, &mut buf)).expect("the poll should deliver");

        assert_eq!(&buf[..len], b"the payload");
    }

    #[test]
    fn configure_programs_the_filter_and_sleeps_a_receiver_left_idle() {
        // 7.4.2: a wrong filter is invisible in software and total on air —
        // the device simply stops hearing anything addressed to it
        let radio = MockRadio::acking();
        let mlme = Mlme::new(radio.clone());

        block_on(mlme.configure(MacConfig::joined(15, PAN, ShortAddress(0x5678))));

        assert_eq!(radio.channel(), 15, "phyCurrentChannel");
        assert_eq!(radio.pan_id(), Some(PAN.0), "macPANId");
        assert_eq!(radio.short_address(), Some(0x5678), "macShortAddress");
        assert!(!radio.slept(), "nothing asked the radio to sleep yet");

        block_on(mlme.configure(MacConfig::rx_on_when_idle(false)));

        assert!(!radio.rx_when_idle());
        assert!(radio.slept(), "a battery device must not be left listening");
    }

    #[test]
    fn a_timed_out_poll_does_not_consume_a_frame_that_arrives_later() {
        // the MAC races `receive` against a timeout and drops the future when
        // the timeout wins, so a frame must not go down with it — the
        // cancellation-safety contract every `RadioDriver` owes the MAC
        let radio = MockRadio::with_outcomes(&[TxOutcome {
            acked: true,
            frame_pending: true,
        }]);
        let mlme = Mlme::new(radio.clone());
        let mut buf = [0u8; 64];

        let error = block_on(mlme.poll_data(COORD, &mut buf)).unwrap_err();
        assert!(matches!(error, MacError::NoData), "got {error:?}");

        radio.queue_data_frame(COORD, Address::Short(PAN, MacShortAddress(0x1234)), b"late");
        let (len, _) = block_on(mlme.receive(&mut buf)).expect("the late frame should survive");

        assert_eq!(&buf[..len], b"late");
    }

    fn descriptor(channel: u8) -> PanDescriptor {
        PanDescriptor {
            channel,
            coord_addr_mode: 0x2,
            coord_pan_id: ShortAddress(0x1234),
            coord_address: Address::Short(PanId(0x1234), MacShortAddress(0x0000)),
            superframe_spec: SuperframeSpecification {
                beacon_order: BeaconOrder::OnDemand,
                superframe_order: SuperframeOrder::Inactive,
                final_cap_slot: 0,
                battery_life_extension: false,
                pan_coordinator: true,
                association_permit: true,
            },
            link_quality: 255,
            security_use: false,
            zigbee_beacon: ZigbeeBeacon {
                protocol_id: 0,
                stack_profile: StackProfile(0),
                extended_pan_id: IeeeAddress(0),
                tx_offset: ByteArray([0; 3]),
                update_id: 0,
            },
        }
    }

    #[test]
    fn a_scan_keeps_at_most_one_descriptor_per_channel() {
        // the list is bounded either way, but only `heapless` says so in the
        // type: with `alloc` a coordinator answering on every channel of a
        // repeated scan would otherwise grow it without end
        let mut found = PanDescriptorList::new();
        for i in 0..MAX_PAN_DESCRIPTOR_SIZE {
            assert!(
                push_pan_descriptor(&mut found, descriptor(11 + i as u8)),
                "descriptor {i} should fit"
            );
        }

        assert!(!push_pan_descriptor(&mut found, descriptor(26)));
        assert_eq!(found.len(), MAX_PAN_DESCRIPTOR_SIZE);
    }
}
