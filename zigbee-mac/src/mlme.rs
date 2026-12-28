//! The MAC sublayer management entity (MLME), independent of the radio.
use core::ops::Range;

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
#[cfg(feature = "parent")]
use zigbee_types::sync::SingleWaiterEvent;

use crate::fair_mutex::FairMutex;
use crate::fair_mutex::FairMutexGuard;
use crate::frame;
use crate::radio::AckRequest;
use crate::radio::Radio;
use crate::radio::RadioConfig;
use crate::radio::RandomSource;
use crate::radio::RxWaiter;

#[cfg(feature = "parent")]
mod parent;
#[cfg(feature = "parent")]
pub use parent::MAX_BEACON_PAYLOAD_LENGTH;
#[cfg(feature = "parent")]
pub use parent::MAX_INDICATIONS;
#[cfg(feature = "parent")]
pub use parent::MAX_TRANSACTIONS;
#[cfg(feature = "parent")]
pub use parent::ParentIndication;
#[cfg(feature = "parent")]
pub use parent::ParentMac;
#[cfg(feature = "parent")]
pub use parent::TransactionStatus;

pub const MAX_IEEE802154_CHANNELS: usize = 27;

/// The most networks one scan reports, across all channels.
#[cfg(not(feature = "alloc"))]
pub const MAX_PAN_DESCRIPTOR_SIZE: usize = MAX_IEEE802154_CHANNELS;
#[cfg(feature = "alloc")]
pub const MAX_PAN_DESCRIPTOR_SIZE: usize = 256;

pub const A_BASE_SLOT_DURATION: u32 = 60;
pub const A_NUM_SUPER_FRAME_SLOTS: u32 = 16;
pub const A_BASE_SUPER_FRAME_DURATION: u32 = A_BASE_SLOT_DURATION * A_NUM_SUPER_FRAME_SLOTS;

/// The maximum time, in symbols, a device shall wait for a response command
/// to be available following a request command. See IEEE 802.15.4-2003 7.4.2.
/// aResponseWaitTime = 32 * aBaseSuperframeDuration = 32 * 960 = 30720 symbols.
pub const A_RESPONSE_WAIT_TIME: u32 = 32 * A_BASE_SUPER_FRAME_DURATION;

/// The largest `ScanDuration` a scan may be asked for. See IEEE 802.15.4-2003
/// 7.1.11.1, where the value is an exponent and the range is 0 to 14.
pub const MAX_SCAN_DURATION: u8 = 14;

/// The maximum number of retries allowed after a transmission failure (i.e. a
/// missing acknowledgment). See IEEE 802.15.4-2003 7.4.2 (aMaxFrameRetries).
pub const A_MAX_FRAME_RETRIES: u8 = 3;

/// The maximum time, in symbols, to wait for a frame intended as a response to
/// a data request frame. See IEEE 802.15.4-2003 7.4.1 (aMaxFrameResponseTime).
pub const A_MAX_FRAME_RESPONSE_TIME: u32 = 1220;

/// MAC attributes the network layer programs (see [`SoftMac::configure`]).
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
    /// Keep the receiver on while idle (`macRxOnWhenIdle`, IEEE 802.15.4
    /// 7.4.2).
    pub rx_on_when_idle: Option<bool>,
}

impl MacConfig {
    /// Attributes of a device operating as a member of a network, filtering on
    /// its addresses.
    pub fn joined(channel: u8, pan_id: PanId, short_address: ShortAddress) -> Self {
        Self {
            channel: Some(channel),
            pan_id: Some(pan_id),
            short_address: Some(short_address),
            promiscuous: Some(false),
            rx_on_when_idle: None,
        }
    }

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

/// A data frame delivered to this device, as MCPS-DATA.indication reports it
/// (7.1.1.3).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct DataIndication {
    /// Payload bytes written into the caller's buffer.
    pub len: usize,
    /// Link quality of the frame (7.4.1.8).
    pub lqi: u8,
    /// Who sent the frame; `None` if the frame carries no source address.
    #[cfg_attr(feature = "defmt", defmt(Debug2Format))]
    pub src: Option<Address>,
}

impl DataIndication {
    /// A frame of `len` payload bytes received from `src` at `lqi`.
    pub const fn new(len: usize, lqi: u8, src: Option<Address>) -> Self {
        Self { len, lqi, src }
    }
}

/// A data frame an MLME-POLL retrieved from the coordinator (7.1.16.1).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct PolledData {
    /// Payload bytes written into the caller's buffer.
    pub len: usize,
    /// Link quality of the frame (7.4.1.8).
    pub lqi: u8,
    /// Who sent the frame; `None` if the frame carries no source address.
    #[cfg_attr(feature = "defmt", defmt(Debug2Format))]
    pub src: Option<Address>,
    /// The coordinator holds more data for this device, to be retrieved by
    /// another poll (7.2.1.1.3).
    pub frame_pending: bool,
}

impl PolledData {
    /// A frame of `len` payload bytes retrieved from `src` at `lqi`, with the
    /// coordinator's frame pending flag.
    pub const fn new(len: usize, lqi: u8, src: Option<Address>, frame_pending: bool) -> Self {
        Self {
            len,
            lqi,
            src,
            frame_pending,
        }
    }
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

#[non_exhaustive]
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
    /// An error from a radio driver without a typed variant.
    #[error("radio driver error: {0}")]
    Radio(&'static str),
    #[error("timed out waiting for the radio (held by another MAC operation)")]
    RadioLockTimeout,
    #[error("radio lock wait queue full (too many concurrent MAC operations)")]
    RadioLockQueueFull,
    #[cfg(feature = "parent")]
    #[error("no short address assigned")]
    NoShortAddress,
    #[cfg(feature = "parent")]
    #[error("no room for another indirect transaction")]
    TransactionOverflow,
    #[cfg(feature = "parent")]
    #[error("invalid parameter")]
    InvalidParameter,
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

impl PanDescriptor {
    /// A descriptor for a beacon heard from `coord_address` (7.1.5.1.1).
    ///
    /// The addressing mode and PAN identifier are taken from `coord_address`.
    pub fn new(
        channel: u8,
        coord_address: Address,
        superframe_spec: SuperframeSpecification,
        link_quality: u8,
        security_use: bool,
        zigbee_beacon: ZigbeeBeacon,
    ) -> Self {
        Self {
            channel,
            coord_addr_mode: match coord_address {
                Address::Short(_, _) => 0x2,
                Address::Extended(_, _) => 0x3,
            },
            coord_pan_id: coord_address.pan_id().0.into(),
            coord_address,
            superframe_spec,
            link_quality,
            security_use,
            zigbee_beacon,
        }
    }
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
const ASSOCIATE_REQUEST_RETRIES: u8 = 3;

const ASSOCIATE_POLL_RETRIES: u8 = 5;

const RADIO_LOCK_TIMEOUT_MS: u64 = 5_000;

struct State<R: Radio> {
    radio: R,
    delay: R::Delay,
    seq: frame::SeqNumber,
    config: RadioConfig,
    applied: RadioConfig,
    #[cfg(feature = "parent")]
    parent: parent::ParentState<R>,
}

/// The MAC sub-layer as the network layer uses it: the MLME and MCPS
/// primitives a Zigbee end device needs (IEEE 802.15.4-2003 7.1).
///
/// [`SoftMac`] implements it over any [`Radio`]. Implement it directly for
/// a radio that runs its own 802.15.4 MAC, such as a MAC coprocessor.
///
/// All methods take `&self`, so receive and transmit can run concurrently
/// from separate tasks.
pub trait Mac {
    /// The device's IEEE (extended) address.
    fn ieee_address(&self) -> IeeeAddress;

    /// MLME-SET.request of the addressing attributes (7.4.2) and the
    /// operating channel.
    ///
    /// The radio keeps filtering on the attributes it had when this fails.
    async fn configure(&self, config: MacConfig) -> Result<(), MacError>;

    /// MLME-SCAN.request (7.1.11); active scans only.
    async fn scan_network(
        &self,
        ty: ScanType,
        channels: Range<u8>,
        duration: u8,
    ) -> Result<ScanResult, MacError>;

    /// MLME-ASSOCIATE.request, returning the association response (7.1.3).
    async fn associate(
        &self,
        channel: u8,
        dest: Address,
        capabilities: CapabilityInformation,
    ) -> Result<AssociationResponse, MacError>;

    /// MLME-POLL.request, returning the received data (7.1.16.1).
    ///
    /// [`MacError::NoData`] if the coordinator has nothing pending,
    /// [`MacError::NoAck`] if it is unreachable.
    async fn poll_data(
        &self,
        coord_address: Address,
        buf: &mut [u8],
    ) -> Result<PolledData, MacError>;

    /// Waits for the next data frame addressed to this device, also while
    /// another operation is in progress.
    async fn receive(&self, buf: &mut [u8]) -> Result<DataIndication, MacError>;

    /// Transmits `payload` as the MSDU of a data frame.
    async fn transmit_data(&self, dest: Address, payload: &[u8]) -> Result<(), MacError>;

    /// A random `u32`, not necessarily cryptographic.
    fn random_u32(&self) -> u32;

    /// A random `u8`, not necessarily cryptographic.
    fn random_u8(&self) -> u8 {
        (self.random_u32() & 0xff) as u8
    }
}

/// The [`Mac`] over a [`Radio`]: builds and parses the frames itself
/// and leaves the radio only transmit and receive.
pub struct SoftMac<R: Radio> {
    state: FairMutex<State<R>>,
    delay: R::Delay,
    rx: R::RxWaiter,
    random: R::Random,
    ieee_address: u64,
    #[cfg(feature = "parent")]
    indicated: SingleWaiterEvent,
}

impl<R: Radio> SoftMac<R> {
    /// Creates the MLME over an initialised radio.
    pub fn new(mut radio: R) -> Self {
        let ieee_address = radio.ieee_address();
        let delay = radio.delay();
        let rx = radio.rx_waiter();
        let random = radio.random();
        let config = RadioConfig::default();
        radio.configure(&config);

        Self {
            state: FairMutex::new(State {
                radio,
                delay: delay.clone(),
                seq: frame::SeqNumber::new(random.random_u32() as u8),
                config,
                applied: config,
                #[cfg(feature = "parent")]
                parent: parent::ParentState::new(random.random_u32() as u8),
            }),
            delay,
            rx,
            random,
            ieee_address,
            #[cfg(feature = "parent")]
            indicated: SingleWaiterEvent::new(),
        }
    }

    async fn wait_ms(&self, ms: u64) {
        let mut delay = self.delay.clone();
        delay.delay_ms(u32::try_from(ms).unwrap_or(u32::MAX)).await;
    }

    async fn lock(&self) -> Result<FairMutexGuard<'_, State<R>>, MacError> {
        select! {
            () = self.wait_ms(RADIO_LOCK_TIMEOUT_MS) => Err(MacError::RadioLockTimeout),
            guard = self.queued_lock() => guard,
        }
    }

    async fn queued_lock(&self) -> Result<FairMutexGuard<'_, State<R>>, MacError> {
        self.state.lock().await.map_err(|_| {
            defmt_or_log::warn!("[MAC] radio lock queue full");
            MacError::RadioLockQueueFull
        })
    }

    async fn receive_data(&self, buf: &mut [u8]) -> Result<DataIndication, MacError> {
        loop {
            {
                let mut state = self.queued_lock().await?;
                let data = state.try_recv_data(buf, frame::AddressFilter::accepts);
                #[cfg(feature = "parent")]
                {
                    let responded = state.respond().await;
                    if state.parent.has_indications() {
                        self.indicated.signal();
                    }
                    responded?;
                }
                if let Some(data) = data? {
                    return Ok(DataIndication::new(data.len, data.lqi, data.src));
                }
            }
            self.rx.wait().await;
        }
    }
}

impl<R: Radio> Mac for SoftMac<R> {
    fn ieee_address(&self) -> IeeeAddress {
        IeeeAddress(self.ieee_address)
    }

    async fn configure(&self, config: MacConfig) -> Result<(), MacError> {
        self.lock().await?.update_config(config);
        Ok(())
    }

    async fn scan_network(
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

    async fn associate(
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

    async fn poll_data(
        &self,
        coord_address: Address,
        buf: &mut [u8],
    ) -> Result<PolledData, MacError> {
        self.lock().await?.poll_data(coord_address, buf).await
    }

    async fn receive(&self, buf: &mut [u8]) -> Result<DataIndication, MacError> {
        let indication = self.receive_data(buf).await?;
        defmt_or_log::trace!("[MLME] rx data, len={}", indication.len);
        Ok(indication)
    }

    async fn transmit_data(&self, dest: Address, payload: &[u8]) -> Result<(), MacError> {
        self.lock().await?.transmit_data(dest, payload).await
    }

    fn random_u32(&self) -> u32 {
        self.random.random_u32()
    }
}

impl<R: Radio> State<R> {
    fn source_address(&self, pan_id: PanId) -> Address {
        frame::source_address(
            pan_id,
            self.config.short_address,
            ExtendedAddress(self.radio.ieee_address()),
        )
    }

    fn radio_err(e: R::Error) -> MacError {
        e.into()
    }

    fn address_filter(&self) -> frame::AddressFilter {
        frame::AddressFilter {
            pan_id: self.config.pan_id,
            short_address: self.config.short_address,
            ieee_address: self.radio.ieee_address(),
            promiscuous: self.config.promiscuous,
        }
    }

    fn apply(&mut self, config: RadioConfig) {
        // each reconfiguration restarts the radio
        if config != self.applied {
            self.radio.configure(&config);
            self.applied = config;
        }
    }

    fn listening(&self) -> RadioConfig {
        RadioConfig {
            rx_on_when_idle: true,
            ..self.config
        }
    }

    async fn transmit_acked(&mut self, psdu: &[u8]) -> Result<bool, MacError> {
        for _ in 0..=A_MAX_FRAME_RETRIES {
            match self.radio.transmit(psdu, AckRequest::Expected).await {
                Ok(outcome) if outcome.acked => return Ok(outcome.frame_pending),
                Ok(_) => defmt_or_log::debug!("[MLME] frame not acked, retrying"),
                // a lost tx-done interrupt: retry rather than wedge the caller
                Err(e) => match Self::radio_err(e) {
                    MacError::TxTimeout => {
                        defmt_or_log::warn!("[MLME] tx-done timeout, retrying");
                    }
                    other => return Err(other),
                },
            }
        }
        Err(MacError::NoAck)
    }

    async fn transmit_unacked(&mut self, psdu: &[u8]) -> Result<(), MacError> {
        self.radio
            .transmit(psdu, AckRequest::None)
            .await
            .map(|_| ())
            .map_err(Self::radio_err)
    }

    async fn recv_matching<T>(
        &mut self,
        timeout_us: u64,
        mut f: impl FnMut(&Frame<'_>, u8) -> Option<T>,
    ) -> Result<Option<T>, MacError> {
        let mut psdu = [0u8; frame::MAX_PHY_PACKET_SIZE];
        let mut timer = self.delay.clone();
        let timeout = timer.delay_us(u32::try_from(timeout_us).unwrap_or(u32::MAX));
        let radio = &mut self.radio;
        let receive = async {
            loop {
                let meta = radio
                    .receive(&mut psdu)
                    .await
                    .map_err(|e: R::Error| e.into())?;
                let Ok(decoded) = psdu[..meta.len].read_with::<Frame<'_>>(&mut 0, FooterMode::None)
                else {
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

    async fn recv_indirect_data(
        &mut self,
        timeout_us: u64,
        buf: &mut [u8],
    ) -> Result<Option<PolledData>, MacError> {
        let mut out = None;
        let filter = self.address_filter();
        let found = self
            .recv_matching(timeout_us, |decoded, lqi| {
                // an indirect response is never a broadcast
                if !filter.accepts_unicast(decoded.header.destination) {
                    return None;
                }
                frame::copy_data_payload(&decoded.content, decoded.payload, lqi, buf).map(
                    |(len, lqi)| {
                        out = Some(PolledData::new(
                            len,
                            lqi,
                            decoded.header.source,
                            decoded.header.frame_pending,
                        ));
                    },
                )
            })
            .await?;
        Ok(found.and(out))
    }

    fn try_recv_data(
        &mut self,
        buf: &mut [u8],
        accepts: impl Fn(&frame::AddressFilter, Option<Address>) -> bool,
    ) -> Result<Option<PolledData>, MacError> {
        let mut psdu = [0u8; frame::MAX_PHY_PACKET_SIZE];
        let filter = self.address_filter();
        while let Some(meta) = self.radio.try_receive(&mut psdu).map_err(Self::radio_err)? {
            let Ok(decoded) = psdu[..meta.len].read_with::<Frame<'_>>(&mut 0, FooterMode::None)
            else {
                continue;
            };
            #[cfg(feature = "parent")]
            let accepted = accepts(&filter, decoded.header.destination)
                || self
                    .parent
                    .accepts_without_destination(&self.config, &decoded.header);
            #[cfg(not(feature = "parent"))]
            let accepted = accepts(&filter, decoded.header.destination);
            if !accepted {
                continue;
            }
            #[cfg(feature = "parent")]
            self.parent.note_command(&decoded);
            if let Some((len, lqi)) =
                frame::copy_data_payload(&decoded.content, decoded.payload, meta.lqi, buf)
            {
                return Ok(Some(PolledData::new(
                    len,
                    lqi,
                    decoded.header.source,
                    decoded.header.frame_pending,
                )));
            }
        }
        Ok(None)
    }

    async fn scan_channel_active(
        &mut self,
        channel: u8,
        duration: u8,
        found: &mut PanDescriptorList,
    ) -> Result<(), MacError> {
        self.apply(RadioConfig {
            channel,
            promiscuous: false,
            ..self.listening()
        });

        let (request, written) = frame::beacon_request(self.seq.next());
        if let Err(e) = self.transmit_unacked(&request[..written]).await {
            defmt_or_log::error!("[MLME-SCAN] error transmitting beacon request: {}", e);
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
        if !matches!(scan_type, ScanType::Active) || duration > MAX_SCAN_DURATION {
            return Err(MacError::InvalidScanParams);
        }

        defmt_or_log::debug!("[MLME-SCAN] start scan");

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

        self.apply(self.config);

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
        // filter so the indirect association response is acked (7.5.6.4)
        self.config = RadioConfig {
            channel,
            pan_id: Some(dest.pan_id().0),
            short_address: None,
            promiscuous: false,
            // 7.3.1.1.2: the capability the request announces takes effect
            // with the association that announced it
            rx_on_when_idle: capabilities.idle_receive,
            #[cfg(feature = "parent")]
            pan_coordinator: false,
        };
        self.apply(self.listening());

        let result = self.associate_listening(dest, capabilities).await;
        if let Ok(response) = &result
            && response.status == AssociationStatus::Successful
        {
            self.config.short_address = Some(response.association_address.0);
        }
        self.apply(self.config);
        result
    }

    async fn associate_listening(
        &mut self,
        dest: Address,
        capabilities: CapabilityInformation,
    ) -> Result<AssociationResponse, MacError> {
        // 7.3.1.1
        let source = Address::Extended(
            PanId::broadcast(),
            ExtendedAddress(self.radio.ieee_address()),
        );
        let timeout_us = u64::from(A_RESPONSE_WAIT_TIME) * 16;

        // listen for a direct answer first, then poll for indirect delivery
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

        Ok(response)
    }

    async fn recv_association_response(
        &mut self,
        timeout_us: u64,
    ) -> Result<Option<AssociationResponse>, MacError> {
        let ieee_address = self.radio.ieee_address();
        let filter = self.address_filter();
        self.recv_matching(timeout_us, |decoded, _| {
            if !filter.accepts(decoded.header.destination) {
                return None;
            }
            match decoded.content {
                FrameContent::Command(Command::AssociationResponse(short_addr, status)) => {
                    Some(AssociationResponse {
                        device_address: IeeeAddress(ieee_address),
                        association_address: ShortAddress(short_addr.0),
                        status,
                    })
                }
                _ => None,
            }
        })
        .await
    }

    async fn poll_data(
        &mut self,
        coord_address: Address,
        buf: &mut [u8],
    ) -> Result<PolledData, MacError> {
        // frames sent directly or after an earlier poll's window are already queued
        while let Some(data) = self.try_recv_data(buf, frame::AddressFilter::accepts_unicast)? {
            if data.len > 0 {
                defmt_or_log::trace!("[MLME-POLL] rx queued data len={}", data.len);
                return Ok(data);
            }
        }
        self.apply(self.listening());
        let result = self.poll_listening(coord_address, buf).await;
        self.apply(self.config);
        result
    }

    async fn poll_listening(
        &mut self,
        coord_address: Address,
        buf: &mut [u8],
    ) -> Result<PolledData, MacError> {
        let source = self.source_address(coord_address.pan_id());
        let (poll, written) = frame::data_request(self.seq.next(), coord_address, source)?;

        if !self.transmit_acked(&poll[..written]).await? {
            // 7.5.6.3
            defmt_or_log::trace!("[MLME-POLL] no data");
            return Err(MacError::NoData);
        }

        let timeout_us = u64::from(A_MAX_FRAME_RESPONSE_TIME) * 16;
        match self.recv_indirect_data(timeout_us, buf).await? {
            None | Some(PolledData { len: 0, .. }) => {
                defmt_or_log::trace!("[MLME-POLL] no data");
                Err(MacError::NoData)
            }
            Some(data) => {
                defmt_or_log::trace!(
                    "[MLME-POLL] rx data len={} pending={}",
                    data.len,
                    data.frame_pending
                );
                Ok(data)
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

    fn update_config(&mut self, update: MacConfig) {
        let config = &mut self.config;
        config.channel = update.channel.unwrap_or(config.channel);
        config.pan_id = update.pan_id.map(|pan_id| pan_id.0).or(config.pan_id);
        config.short_address = update
            .short_address
            .map(|address| address.0)
            .or(config.short_address);
        config.promiscuous = update.promiscuous.unwrap_or(config.promiscuous);
        config.rx_on_when_idle = update.rx_on_when_idle.unwrap_or(config.rx_on_when_idle);
        self.apply(self.config);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use core::pin::pin;
    use core::task::Context;
    use core::task::Poll;
    use core::task::Waker;
    use std::boxed::Box;
    use std::thread::yield_now;
    use std::vec::Vec;

    use ieee802154::mac::ShortAddress as MacShortAddress;
    use ieee802154::mac::beacon::BeaconOrder;
    use ieee802154::mac::beacon::SuperframeOrder;

    use super::*;
    use crate::fair_mutex::MAX_WAITERS;
    use crate::mock::MOCK_IEEE_ADDRESS;
    use crate::mock::MockRadio;
    use crate::radio::TxOutcome;

    const PAN: PanId = PanId(0x1234);
    const COORD: Address = Address::Short(PAN, MacShortAddress(0x0000));
    const US: u16 = 0x1234;

    fn capabilities(idle_receive: bool) -> CapabilityInformation {
        CapabilityInformation {
            full_function_device: false,
            mains_power: false,
            idle_receive,
            frame_protection: false,
            allocate_address: true,
        }
    }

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
    fn a_waiting_receive_does_not_hold_the_radio_against_a_transmit() {
        let radio = MockRadio::acking();
        let mlme = SoftMac::new(radio.clone());
        let mut buf = [0u8; frame::MAX_PHY_PACKET_SIZE];
        let mut cx = Context::from_waker(Waker::noop());

        let mut receive = pin!(mlme.receive(&mut buf));
        assert!(
            receive.as_mut().poll(&mut cx).is_pending(),
            "no frame queued"
        );

        let mut transmit = pin!(mlme.transmit_data(COORD, &[1, 2, 3]));
        assert!(
            matches!(transmit.as_mut().poll(&mut cx), Poll::Ready(Ok(()))),
            "the waiting receive must not hold the radio"
        );
        assert_eq!(radio.transmissions().len(), 1);
    }

    #[test]
    fn a_broadcast_does_not_wait_for_an_acknowledgement() {
        // 7.2.1.1.2
        let radio = MockRadio::acking();
        let mlme = SoftMac::new(radio.clone());
        let dest = Address::Short(PAN, MacShortAddress(0xffff));
        block_on(mlme.transmit_data(dest, &[1, 2, 3])).unwrap();

        assert_eq!(radio.transmissions().len(), 1);
        assert_eq!(radio.transmissions()[0].1, AckRequest::None);
    }

    #[test]
    fn a_unicast_asks_for_an_acknowledgement() {
        let radio = MockRadio::acking();
        let mlme = SoftMac::new(radio.clone());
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
        // 7.5.6.4
        let radio = MockRadio::silent();
        let mlme = SoftMac::new(radio.clone());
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
        // 7.5.6.3
        let radio = MockRadio::acking();
        let mlme = SoftMac::new(radio.clone());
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
        // 7.5.3.1
        let radio = MockRadio::silent();
        let mlme = SoftMac::new(radio.clone());
        let error = block_on(mlme.associate(13, COORD, capabilities(false))).unwrap_err();

        assert!(matches!(error, MacError::NoData), "got {error:?}");
        let attempts =
            usize::from(ASSOCIATE_REQUEST_RETRIES) * (usize::from(A_MAX_FRAME_RETRIES) + 1);
        assert_eq!(
            radio.transmissions().len(),
            attempts,
            "each of the {ASSOCIATE_REQUEST_RETRIES} rounds exhausts its frame retries"
        );
        let handshake = radio.configs()[1];
        assert_eq!(
            handshake.channel, 13,
            "the handshake runs on the given channel"
        );
        assert_eq!(
            handshake.pan_id,
            Some(PAN.0),
            "and filters on the parent's PAN"
        );
        assert!(handshake.rx_on_when_idle, "with the receiver on");
        assert!(
            !radio.config().rx_on_when_idle,
            "a failed handshake must not leave the receiver on"
        );
    }

    #[test]
    fn a_poll_delivers_a_frame_already_queued_without_polling() {
        // a listening device's parent sends directly, frame pending stays clear
        let radio = MockRadio::acking();
        let mlme = SoftMac::new(radio.clone());
        block_on(mlme.configure(MacConfig::joined(15, PAN, ShortAddress(US)))).unwrap();
        radio.queue_data_frame(
            COORD,
            Address::Short(PAN, MacShortAddress(0xffff)),
            b"link status",
        );
        radio.queue_data_frame(COORD, Address::Short(PAN, MacShortAddress(US)), b"key");

        let mut buf = [0u8; 64];
        let PolledData { len, .. } =
            block_on(mlme.poll_data(COORD, &mut buf)).expect("the poll should deliver");

        assert_eq!(&buf[..len], b"key");
        assert!(radio.transmissions().is_empty(), "no data request needed");
    }

    #[test]
    fn a_poll_listens_and_then_restores_the_standing_configuration() {
        let radio = MockRadio::acking();
        let mlme = SoftMac::new(radio.clone());
        block_on(mlme.configure(MacConfig::joined(15, PAN, ShortAddress(0x5678)))).unwrap();
        let standing = radio.config();

        let mut buf = [0u8; 64];
        let _ = block_on(mlme.poll_data(COORD, &mut buf));

        let configs = radio.configs();
        assert!(
            configs[configs.len() - 2].rx_on_when_idle,
            "listens for the response"
        );
        assert_eq!(radio.config(), standing);
    }

    #[test]
    fn a_broadcast_does_not_shadow_an_indirect_response() {
        let radio = MockRadio::with_outcomes(&[TxOutcome {
            acked: true,
            frame_pending: true,
        }]);
        let mlme = SoftMac::new(radio.clone());
        block_on(mlme.configure(MacConfig::joined(15, PAN, ShortAddress(US)))).unwrap();
        let us = Address::Short(PAN, MacShortAddress(US));
        radio.queue_data_frame(
            COORD,
            Address::Short(PAN, MacShortAddress(0xffff)),
            b"link status",
        );
        radio.queue_data_frame(COORD, us, b"held for us");

        let mut buf = [0u8; 64];
        let PolledData { len, .. } =
            block_on(mlme.poll_data(COORD, &mut buf)).expect("the poll should deliver");

        assert_eq!(&buf[..len], b"held for us");
    }

    #[test]
    fn a_poll_passes_over_a_command_frame() {
        let radio = MockRadio::with_outcomes(&[TxOutcome {
            acked: true,
            frame_pending: true,
        }]);
        let mlme = SoftMac::new(radio.clone());
        block_on(mlme.configure(MacConfig::joined(15, PAN, ShortAddress(US)))).unwrap();
        radio.queue_association_response(
            COORD,
            ExtendedAddress(MOCK_IEEE_ADDRESS),
            US,
            AssociationStatus::Successful,
        );
        radio.queue_data_frame(
            COORD,
            Address::Short(PAN, MacShortAddress(US)),
            b"the payload",
        );

        let mut buf = [0u8; 64];
        let PolledData { len, .. } =
            block_on(mlme.poll_data(COORD, &mut buf)).expect("the poll should deliver");

        assert_eq!(&buf[..len], b"the payload");
    }

    #[test]
    fn a_poll_reports_data_the_coordinator_still_holds() {
        // 7.2.1.1.3
        let radio = MockRadio::acking();
        let mlme = SoftMac::new(radio.clone());
        block_on(mlme.configure(MacConfig::joined(15, PAN, ShortAddress(US)))).unwrap();
        let us = Address::Short(PAN, MacShortAddress(US));
        radio.queue_data_frame_with_more_pending(COORD, us, b"first");
        radio.queue_data_frame(COORD, us, b"last");

        let mut buf = [0u8; 64];
        let first = block_on(mlme.poll_data(COORD, &mut buf)).expect("the first frame");
        assert!(first.frame_pending, "the first frame announces the last");
        let last = block_on(mlme.poll_data(COORD, &mut buf)).expect("the last frame");
        assert!(!last.frame_pending);
    }

    #[test]
    fn configure_merges_into_the_standing_configuration() {
        // 7.4.2
        let radio = MockRadio::acking();
        let mlme = SoftMac::new(radio.clone());

        block_on(mlme.configure(MacConfig::joined(15, PAN, ShortAddress(0x5678)))).unwrap();

        assert_eq!(
            radio.config(),
            RadioConfig {
                channel: 15,
                pan_id: Some(PAN.0),
                short_address: Some(0x5678),
                promiscuous: false,
                rx_on_when_idle: false,
                #[cfg(feature = "parent")]
                pan_coordinator: false,
            }
        );

        block_on(mlme.configure(MacConfig::rx_on_when_idle(true))).unwrap();
        assert!(radio.config().rx_on_when_idle);
        assert_eq!(radio.config().short_address, Some(0x5678), "kept");

        let applied = radio.configs().len();
        block_on(mlme.configure(MacConfig::rx_on_when_idle(true))).unwrap();
        assert_eq!(
            radio.configs().len(),
            applied,
            "an unchanged config is not reapplied"
        );
    }

    #[test]
    fn configure_reports_a_full_radio_lock_queue() {
        let radio = MockRadio::with_outcomes(&[TxOutcome {
            acked: true,
            frame_pending: true,
        }]);
        let mlme = SoftMac::new(radio);
        let mut cx = Context::from_waker(Waker::noop());
        let mut buf = [0u8; 64];

        let mut holder = pin!(mlme.poll_data(COORD, &mut buf));
        assert!(
            holder.as_mut().poll(&mut cx).is_pending(),
            "listening for the response holds the radio"
        );
        let mut queued: Vec<_> = (0..MAX_WAITERS)
            .map(|_| Box::pin(mlme.configure(MacConfig::channel(15))))
            .collect();
        for waiter in &mut queued {
            assert!(waiter.as_mut().poll(&mut cx).is_pending(), "queued");
        }

        let mut rejected = pin!(mlme.configure(MacConfig::channel(16)));
        assert!(
            matches!(
                rejected.as_mut().poll(&mut cx),
                Poll::Ready(Err(MacError::RadioLockQueueFull))
            ),
            "a dropped configuration leaves the radio filtering on stale addresses"
        );
    }

    #[test]
    fn an_association_applies_the_announced_idle_receive() {
        // 7.3.1.1.2: no second configure stands between the association and
        // the caller's confirm
        let radio = MockRadio::acking();
        let mlme = SoftMac::new(radio.clone());
        radio.queue_association_response(
            COORD,
            ExtendedAddress(MOCK_IEEE_ADDRESS),
            US,
            AssociationStatus::Successful,
        );

        let response = block_on(mlme.associate(13, COORD, capabilities(true))).unwrap();

        assert_eq!(response.association_address, ShortAddress(US));
        assert!(
            radio.config().rx_on_when_idle,
            "an rx-on device keeps listening once associated"
        );
        assert_eq!(
            radio.config().short_address,
            Some(US),
            "and filters on the address it was assigned"
        );
    }

    #[test]
    fn an_association_response_for_another_device_is_ignored() {
        // 7.5.6.2; the mock radio has no address filter, and neither need a
        // real one
        let radio = MockRadio::acking();
        let mlme = SoftMac::new(radio.clone());
        radio.queue_association_response(
            COORD,
            ExtendedAddress(MOCK_IEEE_ADDRESS ^ 0xff),
            0x1234,
            AssociationStatus::Successful,
        );

        let mut cx = Context::from_waker(Waker::noop());
        let mut associate = pin!(mlme.associate(15, COORD, capabilities(false)));
        assert!(
            associate.as_mut().poll(&mut cx).is_pending(),
            "a response naming another device must not complete the association"
        );
    }

    #[test]
    fn a_timed_out_poll_does_not_consume_a_frame_that_arrives_later() {
        let radio = MockRadio::with_outcomes(&[TxOutcome {
            acked: true,
            frame_pending: true,
        }]);
        let mlme = SoftMac::new(radio.clone());
        block_on(mlme.configure(MacConfig::joined(15, PAN, ShortAddress(US)))).unwrap();
        let mut buf = [0u8; 64];

        let error = block_on(mlme.poll_data(COORD, &mut buf)).unwrap_err();
        assert!(matches!(error, MacError::NoData), "got {error:?}");

        radio.queue_data_frame(COORD, Address::Short(PAN, MacShortAddress(US)), b"late");
        let indication = block_on(mlme.receive(&mut buf)).expect("the late frame should survive");

        assert_eq!(&buf[..indication.len], b"late");
        assert_eq!(indication.src, Some(COORD));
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
    fn a_scan_caps_the_pan_descriptor_list() {
        let mut found = PanDescriptorList::new();
        for i in 0..MAX_PAN_DESCRIPTOR_SIZE {
            let channel = 11 + (i % 16) as u8;
            assert!(
                push_pan_descriptor(&mut found, descriptor(channel)),
                "descriptor {i} should fit"
            );
        }

        assert!(!push_pan_descriptor(&mut found, descriptor(26)));
        assert_eq!(found.len(), MAX_PAN_DESCRIPTOR_SIZE);
    }
}
