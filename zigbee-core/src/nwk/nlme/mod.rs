//! Network Management Entity
//!
//! The NLME shall provide a management service to allow an application to
//! interact with the stack.
//!
//! it provides:
//! * configuring a new device
//! * starting a network
//! * joining, rejoining and leaving a network
//! * addressing
//! * neighbor discovery
//! * route discovery
//! * reception control
//! * routing

use core::cmp::Reverse;
use core::slice;
use core::sync::atomic::AtomicU8;
use core::sync::atomic::AtomicU32;
use core::sync::atomic::Ordering;

use byte::BytesExt;
use byte::TryRead;
use embedded_hal_async::delay::DelayNs;
use management::NlmeEdScanConfirm;
use management::NlmeEdScanRequest;
use management::NlmeJoinConfirm;
use management::NlmeJoinRequest;
use management::NlmeJoinStatus;
use management::NlmeLeaveConfirm;
use management::NlmeLeaveIndication;
use management::NlmeLeaveRequest;
use management::NlmeLeaveStatus;
use management::NlmeNetworkDiscoveryConfirm;
use management::NlmeNetworkFormationConfirm;
use management::NlmeNetworkFormationRequest;
use management::NlmeNwkStatusIndication;
use management::NlmePermitJoiningConfirm;
use management::NlmePermitJoiningRequest;
use management::NlmeStartRouterConfirm;
use management::NlmeStartRouterRequest;
use management::RejoinNetwork;
use thiserror::Error;
use zigbee_mac::Address;
use zigbee_mac::AssociationStatus;
use zigbee_mac::MacShortAddress;
use zigbee_mac::PanId;
use zigbee_mac::mlme::A_RESPONSE_WAIT_TIME;
use zigbee_mac::mlme::Mac;
use zigbee_mac::mlme::MacConfig;
use zigbee_mac::mlme::MacError;
use zigbee_mac::mlme::ScanType;
use zigbee_mac::mlme::SoftMac;
use zigbee_types::IeeeAddress;
use zigbee_types::ShortAddress;
use zigbee_types::StorageVec;
use zigbee_types::select;
use zigbee_types::sync::Signal;
use zigbee_types::sync::SingleWaiterEvent;
use zigbee_types::sync::with_timeout;

use crate::nwk::frame::CommandFrame as NwkCommandFrame;
use crate::nwk::frame::DataFrame as NwkDataFrame;
use crate::nwk::frame::Frame as NwkFrame;
use crate::nwk::frame::command::Command;
use crate::nwk::frame::command::end_device_timeout_request;
use crate::nwk::frame::command::end_device_timeout_request::EndDeviceTimeoutRequest;
use crate::nwk::frame::command::end_device_timeout_response::EndDeviceTimeoutResponse;
use crate::nwk::frame::command::leave::CommandOptions as LeaveCommandOptions;
use crate::nwk::frame::command::leave::Leave;
use crate::nwk::frame::command::network_status::NetworkStatusCode;
use crate::nwk::frame::command::rejoin_request;
use crate::nwk::frame::command::rejoin_request::RejoinRequest;
use crate::nwk::frame::command::rejoin_response::RejoinResponse;
use crate::nwk::frame::frame_control::DiscoverRoute;
use crate::nwk::frame::frame_control::FrameControl as NwkFrameControl;
use crate::nwk::frame::frame_control::FrameType as NwkFrameType;
use crate::nwk::frame::header::Header as NwkHeader;
use crate::nwk::nib;
use crate::nwk::nib::CapabilityInformation;
use crate::nwk::nib::DeviceType;
use crate::nwk::nib::MAX_NEIGBOUR_TABLE;
use crate::nwk::nib::MAX_PARENT_LINK_COST;
use crate::nwk::nib::NWK_BROADCAST_ADDRESS_MIN;
use crate::nwk::nib::NWK_BROADCAST_ALL;
use crate::nwk::nib::NWK_COORDINATOR_ADDRESS;
use crate::nwk::nib::NWK_UNASSIGNED_ADDRESS;
use crate::nwk::nib::NWKC_PROTOCOL_VERSION;
use crate::nwk::nib::Nib;
use crate::nwk::nib::NwkNeighbor;
use crate::nwk::nib::link_cost_from_lqi;
use crate::nwk::nib::relationship;
use crate::security::SecurityContext;

/// Network management entity
pub mod management;

// sentinel for `pending_timeout_request`: no request outstanding
const NO_PENDING_TIMEOUT: u8 = 0xff;

// poll attempts while waiting for the parent to deliver a buffered Rejoin
// Response (3.4.7.1: indirect transmission for a sleepy child)
const REJOIN_RESPONSE_POLL_ATTEMPTS: u8 = 20;

// IEEE 802.15.4 7.5.6.3 aResponseWaitTime at 16 µs per symbol
const RESPONSE_WAIT_US: u32 = A_RESPONSE_WAIT_TIME * 16;

// `parent_timeout_remaining_ms` value meaning "not tracking": either no
// timeout was negotiated or it already expired
const PARENT_TIMEOUT_INACTIVE: u32 = 0;

fn timeout_ms(timeout_enum: u8) -> Option<u32> {
    end_device_timeout_request::timeout_seconds(timeout_enum).map(|s| s.saturating_mul(1000))
}

// consecutive transmit failures classifying the link to the parent as failed
// (3.6.3.7 leaves the counting scheme to the implementer)
const MAX_PARENT_TRANSMIT_FAILURES: u8 = 3;

#[derive(Debug, Error)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum NetworkError {
    #[error("mac error: {0}")]
    MacError(#[from] MacError),
    #[error("not joined to a network")]
    NotJoined,
    #[error("no transport key received from coordinator")]
    NoTransportKey,
    #[error("frame parse error")]
    ParseError,
    #[error("invalid frame")]
    InvalidFrame,
    #[error("frame does not fit a single APS frame")]
    FrameTooLong,
    #[error("no APS acknowledgement received")]
    AckTimeout,
    #[error("parent link failure")]
    ParentLinkFailure,
    #[error("security error: {0}")]
    SecurityError(#[from] crate::security::SecurityError),
}

impl From<byte::Error> for NetworkError {
    fn from(_: byte::Error) -> Self {
        Self::ParseError
    }
}

/// Network Layer Management Entity (3.2.2).
///
/// Provides the management service access point (NLME-SAP) that allows
/// the next higher layer to interact with the NWK layer: network
/// discovery, formation, joining, rejoining, data transmission, etc.
pub struct Nlme<M: Mac, D> {
    mac: M,
    delay: D,
    nwk_seq: AtomicU8,
    // requested timeout enum awaiting a response (3.6.10.2); 0xff = none
    pending_timeout_request: AtomicU8,
    // timeout enum the parent accepted (3.6.10.2); 0xff = none. volatile: every
    // join and rejoin negotiates it anew
    negotiated_timeout: AtomicU8,
    // remaining time before the parent is assumed to have aged this device out
    // (3.6.10.6); the parent's neighbor entry is the only one an end device
    // tracks, and the counter is volatile, so it lives here rather than in the
    // flash-backed neighbor table
    parent_timeout_remaining_ms: AtomicU32,
    // Rejoin Response (3.4.7) handed from the receive path to the rejoin
    // procedure waiting for it
    rejoin_response: Signal<RejoinResponse>,
    // End Device Timeout Response (3.4.12) handed from the receive path to the
    // keepalive waiting for it
    timeout_response: Signal<EndDeviceTimeoutResponse>,
    poll_request: SingleWaiterEvent,
    // NLME-LEAVE.indication (3.2.2.19) raised by the receive path for the
    // higher layer, which decides whether to re-commission or rejoin
    leave_indication: Signal<NlmeLeaveIndication>,
    // NLME-NWK-STATUS.indication (3.2.2.32) reporting a network failure to the
    // higher layer
    nwk_status_indication: Signal<NlmeNwkStatusIndication>,
    // consecutive transmit failures per neighbor with an outgoing link
    // (3.6.3.7). Volatile link health: a reboot has no failed transmissions
    // behind it, so this never reaches the flash-backed neighbor table
    transmit_failures: spin::RwLock<StorageVec<(ShortAddress, u8), MAX_NEIGBOUR_TABLE>>,
}

/// Keepalive method negotiated with the router parent (3.6.10.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum KeepaliveMethod {
    /// The parent tracks a MAC data poll as a keepalive
    /// (`nwkParentInformation` bit 0).
    MacDataPoll,
    /// The parent expects an End Device Timeout Request
    /// (`nwkParentInformation` bit 1).
    TimeoutRequest,
    /// No timeout was negotiated: the parent ages this device out on its own
    /// terms and no keepalive is sent.
    None,
}

impl<M, D> Nlme<M, D>
where
    M: Mac,
    D: DelayNs + Clone,
{
    /// Creates a new instance owning the given MAC and a delay to time the
    /// waits for responses from the parent.
    ///
    /// Mirrors the MAC's hardware-provisioned IEEE address into
    /// `nwkIeeeAddress`, so it is valid even when resuming on a network
    /// without re-associating. The information bases must be initialized
    /// first.
    pub fn new(mac: M, delay: D) -> Self {
        nib::get_ref().update_ieee_address(|value| *value = mac.ieee_address());
        let nwk_seq = AtomicU8::new(mac.random_u8());
        Self {
            mac,
            delay,
            nwk_seq,
            pending_timeout_request: AtomicU8::new(NO_PENDING_TIMEOUT),
            negotiated_timeout: AtomicU8::new(NO_PENDING_TIMEOUT),
            parent_timeout_remaining_ms: AtomicU32::new(PARENT_TIMEOUT_INACTIVE),
            rejoin_response: Signal::new(),
            timeout_response: Signal::new(),
            poll_request: SingleWaiterEvent::new(),
            leave_indication: Signal::new(),
            nwk_status_indication: Signal::new(),
            transmit_failures: spin::RwLock::new(StorageVec::new()),
        }
    }

    /// Returns a random byte from the MAC layer, used for seeding sequence
    /// counters without pulling chip-specific RNG into the core crate.
    pub fn random_u8(&self) -> u8 {
        self.mac.random_u8()
    }

    /// 3.2.2.19 - take a pending NLME-LEAVE.indication, if any.
    ///
    /// Reports that this device was removed from the network (device address
    /// `None`), or that a neighbor left it. The indication stays pending until
    /// taken.
    pub fn take_leave_indication(&self) -> Option<NlmeLeaveIndication> {
        self.leave_indication.try_take()
    }

    /// 3.2.2.19 - wait for the next NLME-LEAVE.indication.
    pub async fn wait_leave_indication(&self) -> NlmeLeaveIndication {
        self.leave_indication.wait().await
    }

    /// 3.2.2.32 - take a pending NLME-NWK-STATUS.indication, if any.
    ///
    /// Reports a network failure to the higher layer; the indication stays
    /// pending until taken. A status of
    /// [`NetworkStatusCode::ParentLinkFailure`] means the link to the parent
    /// is gone and the device should rejoin (3.6.10.10).
    pub fn take_nwk_status_indication(&self) -> Option<NlmeNwkStatusIndication> {
        self.nwk_status_indication.try_take()
    }

    /// 3.2.2.32 - wait for the next NLME-NWK-STATUS.indication.
    pub async fn wait_nwk_status_indication(&self) -> NlmeNwkStatusIndication {
        self.nwk_status_indication.wait().await
    }

    fn next_nwk_seq(&self) -> u8 {
        self.nwk_seq.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
    }

    /// Build a NWK data frame into `buf`, returning the total frame length.
    ///
    /// When `secure` is true the frame is encrypted with the active
    /// network key.
    fn build_nwk_data_frame(
        &self,
        destination: ShortAddress,
        secure: bool,
        payload: &[u8],
        buf: &mut [u8],
    ) -> Result<usize, NetworkError> {
        let nib = self.nib();
        let frame_control = NwkFrameControl(0)
            .set_frame_type(NwkFrameType::Data)
            .set_protocol_version(NWKC_PROTOCOL_VERSION)
            .set_discover_route(DiscoverRoute::Suppress)
            .set_security_flag(secure);

        let seq = self.next_nwk_seq();
        let header = NwkHeader {
            frame_control,
            destination,
            source: ShortAddress(nib.network_address()),
            // 3.6.2.1
            radius: nib.max_depth().saturating_mul(2),
            sequence_number: seq,
            destination_ieee: None,
            source_ieee: None,
            multicast_control: None,
            source_route_subframe: None,
        };

        if secure {
            let nwk_frame = NwkFrame::Data(NwkDataFrame { header, payload });
            let cx = SecurityContext::get();
            let len = cx.encrypt_nwk_frame_in_place(nwk_frame, buf)?;
            Ok(len)
        } else {
            let offset = &mut 0;
            buf.write_with(offset, header, ())?;
            let hdr_len = *offset;
            let payload_len = payload.len().min(buf.len() - hdr_len);
            buf[hdr_len..hdr_len + payload_len].copy_from_slice(&payload[..payload_len]);
            Ok(hdr_len + payload_len)
        }
    }

    /// Build a NWK command frame into `buf`, returning the total frame length
    /// (3.3.2).
    ///
    /// When `secure` is false the frame is sent in the clear, as required for
    /// a Trust Center rejoin (4.6.3.3.2).
    fn build_nwk_command_frame(
        &self,
        destination: ShortAddress,
        command: Command<'_>,
        secure: bool,
        buf: &mut [u8],
    ) -> Result<usize, NetworkError> {
        let nib = self.nib();
        // the destination IEEE address is carried whenever it is known
        // (3.4.6.2, 3.4.11.2)
        let destination_ieee = self.neighbor_ieee_address(destination);
        let frame_control = NwkFrameControl(0)
            .set_frame_type(NwkFrameType::NwkCommand)
            .set_protocol_version(NWKC_PROTOCOL_VERSION)
            .set_discover_route(DiscoverRoute::Suppress)
            .set_security_flag(secure)
            .set_destination_ieee_flag(destination_ieee.is_some())
            .set_source_ieee_flag(true);

        let header = NwkHeader {
            frame_control,
            destination,
            source: ShortAddress(nib.network_address()),
            radius: 1,
            sequence_number: self.next_nwk_seq(),
            destination_ieee,
            source_ieee: Some(*nib.ieee_address()),
            multicast_control: None,
            source_route_subframe: None,
        };

        if !secure {
            let offset = &mut 0;
            buf.write_with(offset, header, ())?;
            buf.write_with(offset, command, ())?;
            return Ok(*offset);
        }

        let nwk_frame = NwkFrame::NwkCommand(NwkCommandFrame { header, command });
        let cx = SecurityContext::get();
        let len = cx.encrypt_nwk_frame_in_place(nwk_frame, buf)?;
        Ok(len)
    }

    /// Build a failed NLME-JOIN.confirm (3.2.2.13.3).
    fn join_failure(status: NlmeJoinStatus) -> NlmeJoinConfirm {
        NlmeJoinConfirm {
            status,
            network_address: ShortAddress(0xffff),
            extended_pan_id: IeeeAddress(0u64),
            channel: 0,
            enhanced_beacon_type: false,
            mac_interface_index: 0u8,
        }
    }

    /// Send an End Device Timeout Request to the parent (3.6.10.2).
    ///
    /// Requests the timeout enumeration from `nwkEndDeviceTimeoutDefault`.
    /// The parent's response is consumed by the receive path and updates
    /// `nwkParentInformation` and the negotiated timeout in the NIB; no
    /// response means a legacy parent and leaves the NIB untouched.
    pub async fn send_end_device_timeout_request(&self) -> Result<(), NetworkError> {
        let requested_timeout = self.nib().end_device_timeout_default();

        let parent = self.parent_short_address()?;
        defmt_or_log::debug!(
            "[NWK] timeout request: parent=0x{:04x}, requested_timeout_enum={}",
            parent.0,
            requested_timeout
        );

        // The IEEE address is optional until learned from received traffic.
        if let Some(ieee) = self.neighbor_ieee_address(parent) {
            defmt_or_log::debug!("[NWK] parent IEEE address: 0x{:016x}", ieee.0);
        }

        let command = Command::EndDeviceTimeoutRequest(EndDeviceTimeoutRequest {
            requested_timeout,
            // all bits reserved, must be 0 (3.4.11.3.2)
            end_device_configuration: 0x00,
        });

        let mut buf = [0u8; 256];
        let len = self.build_nwk_command_frame(parent, command, true, &mut buf)?;
        self.pending_timeout_request
            .store(requested_timeout, Ordering::Relaxed);
        self.mac
            .transmit_data(self.parent_address()?, &buf[..len])
            .await?;
        Ok(())
    }

    /// Program the MAC from the restored information base and report whether
    /// this device is resuming on a network (3.6.8).
    ///
    /// A device that was reset while joined keeps its addresses and channel in
    /// the NIB but the radio comes up unconfigured: the PAN id, short address,
    /// channel and the filtering that goes with membership have to be applied
    /// before it can poll its parent again. A device that is not on a network
    /// is left alone; the scan of a later join tunes the radio.
    pub async fn resume(&self) -> bool {
        let nib = self.nib();
        let network_address = nib.network_address();
        if network_address == NWK_UNASSIGNED_ADDRESS {
            return false;
        }

        let channel = nib.channel_in_use();
        let config = MacConfig {
            // a NIB persisted before the channel was tracked has none; a
            // scanning rejoin finds the network again
            channel: (channel != 0).then_some(channel),
            rx_on_when_idle: Some(nib.capability_information().receiver_on_when_idle()),
            ..MacConfig::joined(channel, PanId(nib.panid()), ShortAddress(network_address))
        };
        if self.mac.configure(config).await.is_err() {
            defmt_or_log::warn!("[NWK] cannot program the radio, not resuming");
            return false;
        }

        true
    }

    /// Negotiate the end-device timeout with the parent (3.6.10.2).
    ///
    /// Sends the request and waits for the parent's response, which stores the
    /// negotiated timeout and the parent's keepalive methods in the NIB.
    /// Returns whether a timeout was negotiated: a legacy parent never answers
    /// and keeps its own default, leaving this device without a keepalive
    /// method.
    pub async fn negotiate_end_device_timeout(&self) -> Result<bool, NetworkError> {
        let result = self.exchange_end_device_timeout().await;
        let keepalive_interval_s = self.keepalive_interval_ms().map(|ms| ms / 1000);
        if let Some(timeout_ms) = self.negotiated_timeout_ms() {
            defmt_or_log::info!(
                "[NWK] end-device timeout negotiated: {}s, keepalive {:?} every {:?}s",
                timeout_ms / 1000,
                self.keepalive_method(),
                keepalive_interval_s
            );
        } else {
            defmt_or_log::info!(
                "[NWK] no end-device timeout negotiated, link check every {:?}s from nwkEndDeviceTimeoutDefault",
                keepalive_interval_s
            );
        }
        result
    }

    async fn exchange_end_device_timeout(&self) -> Result<bool, NetworkError> {
        // armed before tx since the rx loop may deliver the response first
        self.timeout_response.reset();
        self.send_end_device_timeout_request().await?;

        let response = self.wait_timeout_response().await;

        match response {
            Some(response) if response.status == EndDeviceTimeoutResponse::STATUS_SUCCESS => {
                Ok(true)
            }
            Some(response) => {
                defmt_or_log::warn!(
                    "[NWK] end-device timeout rejected (status={:#04x})",
                    response.status
                );
                Ok(false)
            }
            None => {
                defmt_or_log::warn!("[NWK] no end-device timeout response, assuming legacy parent");
                Ok(false)
            }
        }
    }

    /// Recommended maximum poll interval in milliseconds, allowing three
    /// keepalives per negotiated timeout period (3.6.10.3).
    ///
    /// Returns `None` when no timeout was negotiated or the parent does not
    /// support the MAC data poll keepalive method.
    pub fn negotiated_poll_interval_ms(&self) -> Option<u32> {
        if self.keepalive_method() != KeepaliveMethod::MacDataPoll {
            return None;
        }
        self.keepalive_interval_ms()
    }

    /// Keepalive method the parent expects (3.6.10.3).
    ///
    /// Bit 0 of `nwkParentInformation` takes precedence over bit 1; without a
    /// negotiated timeout no keepalive is sent.
    pub fn keepalive_method(&self) -> KeepaliveMethod {
        if self.negotiated_timeout_ms().is_none() {
            return KeepaliveMethod::None;
        }
        let parent_information = self.nib().parent_information();
        if parent_information & EndDeviceTimeoutResponse::MAC_DATA_POLL_KEEPALIVE != 0 {
            KeepaliveMethod::MacDataPoll
        } else if parent_information & EndDeviceTimeoutResponse::TIMEOUT_REQUEST_KEEPALIVE != 0 {
            KeepaliveMethod::TimeoutRequest
        } else {
            KeepaliveMethod::None
        }
    }

    /// Recommended interval between keepalives in milliseconds: three
    /// keepalives per Device Timeout period (3.6.10.3).
    ///
    /// The period is the one negotiated with the parent, or
    /// `nwkEndDeviceTimeoutDefault` while none is. Returns `None` when neither
    /// names a valid timeout.
    pub fn keepalive_interval_ms(&self) -> Option<u32> {
        let timeout_ms = self
            .negotiated_timeout_ms()
            .or_else(|| timeout_ms(self.nib().end_device_timeout_default()))?;
        Some(timeout_ms / 3)
    }

    // negotiated Device Timeout period (Table 3.52)
    fn negotiated_timeout_ms(&self) -> Option<u32> {
        timeout_ms(self.negotiated_timeout.load(Ordering::Relaxed))
    }

    /// Send an End Device Timeout Request as keepalive and await the parent's
    /// response (3.6.10.3), for parents expecting
    /// [`KeepaliveMethod::TimeoutRequest`].
    ///
    /// A successful response restarts the local timeout (3.6.10.6). A missing
    /// or rejected one raises an NLME-NWK-STATUS.indication with
    /// [`NetworkStatusCode::ParentLinkFailure`] and returns
    /// [`NetworkError::ParentLinkFailure`].
    pub async fn send_timeout_request_keepalive(&self) -> Result<(), NetworkError> {
        // armed before tx since the rx loop may deliver the response first
        self.timeout_response.reset();
        if let Err(e) = self.send_end_device_timeout_request().await {
            defmt_or_log::warn!("[NWK] keepalive transmission failed ({:?})", e);
            return Err(self.parent_link_failure());
        }

        let response = self.wait_timeout_response().await;

        match response {
            Some(response) if response.status == EndDeviceTimeoutResponse::STATUS_SUCCESS => {
                self.refresh_parent_timeout();
                Ok(())
            }
            Some(response) => {
                defmt_or_log::warn!("[NWK] keepalive rejected (status={:#04x})", response.status);
                Err(self.parent_link_failure())
            }
            None => {
                defmt_or_log::warn!("[NWK] no keepalive response from parent");
                Err(self.parent_link_failure())
            }
        }
    }

    async fn wait_timeout_response(&self) -> Option<EndDeviceTimeoutResponse> {
        let mut delay = self.delay.clone();
        if let Some(response) = with_timeout(
            self.timeout_response.wait(),
            delay.delay_us(RESPONSE_WAIT_US),
        )
        .await
        {
            return Some(response);
        }
        // IEEE 802.15.4 7.5.6.3 data request aResponseWaitTime after the request
        self.poll_request.signal();
        with_timeout(
            self.timeout_response.wait(),
            delay.delay_us(RESPONSE_WAIT_US),
        )
        .await
    }

    /// Wait until the stack needs a data poll: for an awaited response, or for
    /// data the parent still holds (IEEE 802.15.4 7.5.6.3, 7.2.1.1.3).
    pub async fn wait_poll_request(&self) {
        self.poll_request.wait().await;
    }

    pub(crate) fn request_poll(&self) {
        self.poll_request.signal();
    }

    /// Restart the local end-device timeout after evidence that the parent
    /// still holds this device in its neighbor table (3.6.10.6).
    pub fn refresh_parent_timeout(&self) {
        let remaining = self
            .negotiated_timeout_ms()
            .unwrap_or(PARENT_TIMEOUT_INACTIVE);
        self.parent_timeout_remaining_ms
            .store(remaining, Ordering::Relaxed);
    }

    /// Advance the local end-device timeout by `elapsed_ms` (3.6.10.6).
    ///
    /// Returns `true` once the timeout expires: the parent is assumed to have
    /// aged this device out, which is reported to the higher layer as an
    /// NLME-NWK-STATUS.indication with
    /// [`NetworkStatusCode::ParentLinkFailure`]. Tracking then stops until the
    /// next successful keepalive.
    pub fn tick_parent_timeout(&self, elapsed_ms: u32) -> bool {
        let remaining = self.parent_timeout_remaining_ms.load(Ordering::Relaxed);
        if remaining == PARENT_TIMEOUT_INACTIVE {
            return false;
        }
        let remaining = remaining.saturating_sub(elapsed_ms.max(1));
        self.parent_timeout_remaining_ms
            .store(remaining, Ordering::Relaxed);
        if remaining != PARENT_TIMEOUT_INACTIVE {
            return false;
        }
        defmt_or_log::warn!("[NWK] end-device timeout elapsed, assuming aged out by parent");
        self.parent_link_failure();
        true
    }

    /// Transmit a built frame through the parent, tracking the link
    /// (3.6.3.7).
    ///
    /// Every neighbor with an outgoing link carries a failure counter; once
    /// the link to the parent counts as failed, the higher layer is informed
    /// with an NLME-NWK-STATUS.indication of `ParentLinkFailure` (3.6.3.7.1)
    /// and [`NetworkError::ParentLinkFailure`] is returned.
    async fn transmit_via_parent(&self, buf: &[u8]) -> Result<(), NetworkError> {
        let parent = self.parent_short_address()?;
        let Err(e) = self.mac.transmit_data(self.parent_address()?, buf).await else {
            // an acknowledged frame proves the parent still holds this device
            // in its neighbor table (3.6.10.6)
            self.clear_transmit_failures(parent);
            self.refresh_parent_timeout();
            return Ok(());
        };

        let failures = self.record_transmit_failure(parent);
        defmt_or_log::debug!(
            "[NWK] transmission via parent failed ({:?}), failures={}",
            e,
            failures
        );
        if failures < MAX_PARENT_TRANSMIT_FAILURES {
            return Err(e.into());
        }

        self.clear_transmit_failures(parent);
        Err(self.parent_link_failure())
    }

    // count one more failed transmission to `neighbor` and report the total
    fn record_transmit_failure(&self, neighbor: ShortAddress) -> u8 {
        let mut failures = self.transmit_failures.write();
        if let Some((_, count)) = failures.iter_mut().find(|(addr, _)| *addr == neighbor) {
            *count = count.saturating_add(1);
            return *count;
        }
        // a full map only costs the link its history, so drop the oldest
        if failures.push((neighbor, 1)).is_err() {
            failures.remove(0);
            let _ = failures.push((neighbor, 1));
        }
        1
    }

    fn clear_transmit_failures(&self, neighbor: ShortAddress) {
        let mut failures = self.transmit_failures.write();
        if let Some(index) = failures.iter().position(|(addr, _)| *addr == neighbor) {
            failures.remove(index);
        }
    }

    #[cfg(test)]
    fn transmit_failures(&self, neighbor: ShortAddress) -> u8 {
        self.transmit_failures
            .read()
            .iter()
            .find(|(addr, _)| *addr == neighbor)
            .map_or(0, |(_, count)| *count)
    }

    // raise NLME-NWK-STATUS.indication 0x09 (3.6.3.7.1, 3.6.10.3, 3.2.2.32)
    fn parent_link_failure(&self) -> NetworkError {
        let network_address = self
            .parent_short_address()
            .unwrap_or(ShortAddress(NWK_UNASSIGNED_ADDRESS));
        self.nwk_status_indication.signal(NlmeNwkStatusIndication {
            status: NetworkStatusCode::ParentLinkFailure,
            network_address,
        });
        NetworkError::ParentLinkFailure
    }

    /// Returns a reference to the global NIB singleton.
    pub fn nib(&self) -> &'static Nib {
        nib::get_ref()
    }

    /// Select parent candidates for an association join (3.6.1.4.1.1).
    fn select_parent_candidates(
        &self,
        extended_pan_id: IeeeAddress,
        join_as_router: bool,
    ) -> heapless::Vec<usize, 16> {
        self.select_candidates(extended_pan_id, join_as_router, true)
    }

    /// Select parent candidates for a rejoin (3.6.1.4.2).
    ///
    /// Same selection as for a join except that the network need not permit
    /// joining: a rejoin reconnects a device the network already knows.
    fn select_rejoin_candidates(
        &self,
        extended_pan_id: IeeeAddress,
        join_as_router: bool,
    ) -> heapless::Vec<usize, 16> {
        self.select_candidates(extended_pan_id, join_as_router, false)
    }

    fn select_candidates(
        &self,
        extended_pan_id: IeeeAddress,
        join_as_router: bool,
        require_permit_joining: bool,
    ) -> heapless::Vec<usize, 16> {
        let table = self.nib().neighbor_table();
        defmt_or_log::debug!("[NWK-JOIN] neighbor table: {:?}", &*table);
        let stack_profile = self.nib().stack_profile();
        let permits = |n: &NwkNeighbor| !require_permit_joining || n.permit_joining;
        // BDB 8.2: a steering device may name the wildcard extended PAN id
        // (zero), which matches every discovered network; the join then stores
        // the epid of the network it actually joined (3.6.1.4.1.1)
        let matches_epid =
            |n: &NwkNeighbor| extended_pan_id.0 == 0 || n.extended_pan_id == extended_pan_id;

        // 3.6.1.4.1.1: the update id wraps back to zero, so it is treated as
        // a modular counter - an id `b` is newer than `a` when the signed
        // difference `(b - a) as i8` is positive.
        //
        // nwkUpdateId identifies a snapshot of *one* network's settings
        // (3.5.2), so the newest id is only meaningful among the neighbors of
        // that same network - under the wildcard the table spans several
        let newest_update_id = |epid: IeeeAddress| {
            table
                .iter()
                .filter(|n| n.extended_pan_id == epid && permits(n) && n.potential_parent == 1)
                .map(|n| n.update_id)
                // positive signed difference means id is newer
                .reduce(|best, id| {
                    if id.wrapping_sub(best).cast_signed() > 0 {
                        id
                    } else {
                        best
                    }
                })
        };

        let mut candidates: heapless::Vec<usize, 16> = table
            .iter()
            .enumerate()
            .filter(|(_, n)| {
                // correct network, accepting joins of the right type, low
                // enough link cost, a potential parent, and on the most
                // recent update id of its own network
                matches_epid(n)
                    && permits(n)
                    && if join_as_router {
                        n.router_capacity
                    } else {
                        n.end_device_capacity
                    }
                    && link_cost_from_lqi(n.lqi) <= MAX_PARENT_LINK_COST
                    && n.potential_parent == 1
                    && Some(n.update_id) == newest_update_id(n.extended_pan_id)
            })
            .map(|(i, _)| i)
            .collect();

        // finding no parent is otherwise indistinguishable from a dead radio:
        // report what the scan saw next to what was asked for. a mismatched
        // extended PAN id is by far the most common cause
        if candidates.is_empty() {
            if table.is_empty() {
                defmt_or_log::warn!(
                    "[NWK-JOIN] no suitable parent: the scan found no networks at all"
                );
            } else {
                defmt_or_log::warn!(
                    "[NWK-JOIN] no suitable parent for EPID {:#018x} (joining as {}); the scan saw {} network(s):",
                    extended_pan_id.0,
                    if join_as_router {
                        "router"
                    } else {
                        "end device"
                    },
                    table.len()
                );
                for n in table.iter() {
                    defmt_or_log::warn!(
                        "[NWK-JOIN]   EPID {:#018x} ch {} permit_joining={} router_capacity={} end_device_capacity={} lqi={} link_cost={} potential_parent={} update_id={}",
                        n.extended_pan_id.0,
                        n.logical_channel,
                        n.permit_joining,
                        n.router_capacity,
                        n.end_device_capacity,
                        n.lqi,
                        link_cost_from_lqi(n.lqi),
                        n.potential_parent,
                        n.update_id
                    );
                }
            }
        }

        // nwkStackProfile == 1 prefers minimum depth; the remaining choice is
        // free (3.6.1.4.1.1), so the strongest link goes first
        candidates.sort_unstable_by_key(|&i| {
            let depth = if stack_profile == 1 {
                table[i].depth
            } else {
                0
            };
            (depth, Reverse(table[i].lqi))
        });

        candidates
    }

    /// Build the IEEE 802.15.4 MAC `CapabilityInformation` from the NWK
    /// layer `CapabilityInformation` bitmap (Table 3-62).
    fn build_mac_capabilities(cap: &CapabilityInformation) -> zigbee_mac::CapabilityInformation {
        zigbee_mac::CapabilityInformation {
            // Bit 1 — Device type: 1 if joining as router (FFD)
            full_function_device: cap.device_type(),
            // Bit 2 — Power source
            mains_power: cap.power_source(),
            // Bit 3 — Receiver on when idle
            idle_receive: cap.receiver_on_when_idle(),
            // Bit 6 — Security capability
            frame_protection: cap.security_capability(),
            // Bit 7 — Allocate address
            allocate_address: cap.allocate_address(),
        }
    }

    /// Clear parent information and the negotiated end-device timeout; a
    /// fresh join invalidates both (3.6.1.4.1.1, 3.6.10.2).
    // optional Table 3-64 fields are not retained after joining (3.6.1.4.1.1)
    fn forget_discovered_networks(&self) {
        self.nib().update_neighbor_table(|table| {
            for neighbor in table.iter_mut() {
                neighbor.extended_pan_id = IeeeAddress(0);
                neighbor.logical_channel = 0;
                neighbor.depth = 0;
                neighbor.permit_joining = false;
                neighbor.potential_parent = 0;
                neighbor.router_capacity = false;
                neighbor.end_device_capacity = false;
                neighbor.update_id = 0;
                neighbor.pan_id = 0xffff;
            }
        });
    }

    fn reset_parent_negotiation(&self) {
        self.nib().update_parent_information(|value| *value = 0);
        self.negotiated_timeout
            .store(NO_PENDING_TIMEOUT, Ordering::Relaxed);
        self.parent_timeout_remaining_ms
            .store(PARENT_TIMEOUT_INACTIVE, Ordering::Relaxed);
    }

    /// Find the parent's MAC address from the neighbor table.
    fn parent_address(&self) -> Result<Address, NetworkError> {
        let addr = Address::Short(
            PanId(self.nib().panid()),
            MacShortAddress(self.parent_short_address()?.0),
        );
        Ok(addr)
    }

    /// The IEEE address of a neighbor, once it has been learned from a
    /// received frame carrying the source IEEE address field.
    fn neighbor_ieee_address(&self, network_address: ShortAddress) -> Option<IeeeAddress> {
        self.nib()
            .neighbor_table()
            .iter()
            .find(|n| n.network_address == network_address)
            .map(|n| n.extended_address)
            .filter(|ieee| ieee.0 != 0)
    }

    /// The network address of a neighbor whose IEEE address has been learned
    /// from a received frame (3.4.6.2).
    pub(crate) fn short_address_for_ieee(&self, ieee: IeeeAddress) -> Option<ShortAddress> {
        self.nib()
            .neighbor_table()
            .iter()
            .find(|n| n.extended_address == ieee)
            .map(|n| n.network_address)
    }

    /// Record the IEEE address a received frame reported for its source
    /// (3.4.6.2: it lets us address later commands by both addresses).
    fn learn_neighbor_ieee_address(&self, header: &NwkHeader<'_>) {
        let Some(source_ieee) = header.source_ieee else {
            return;
        };
        let mut table = self.nib().neighbor_table_mut();
        let Some(index) = table.position(|n| n.network_address == header.source) else {
            return;
        };
        // every frame from this neighbor reports the same address, so only the
        // first one is a change worth persisting
        if table
            .get(index)
            .is_some_and(|n| n.extended_address == source_ieee)
        {
            return;
        }
        table.update(index, |neighbor| neighbor.extended_address = source_ieee);
    }

    /// Find the parent's network address from the neighbor table.
    fn parent_short_address(&self) -> Result<ShortAddress, NetworkError> {
        let table = self.nib().neighbor_table();
        let parent = table
            .iter()
            .find(|n| n.relationship == relationship::PARENT)
            .ok_or(NetworkError::NotJoined)?;
        Ok(parent.network_address)
    }

    // a parent adopted by a failed rejoin keeps its beacon channel, the one the
    // radio is tuned to; after a join that field is cleared (3.6.1.4.1.1)
    fn parent_channel(&self) -> u8 {
        let table = self.nib().neighbor_table();
        table
            .iter()
            .find(|n| n.relationship == relationship::PARENT)
            .map(|n| n.logical_channel)
            .filter(|&channel| channel != 0)
            .unwrap_or_else(|| self.nib().channel_in_use())
    }

    /// Issue one MLME-POLL to the parent (3.6.6).
    ///
    /// Returns the raw MAC payload length, or `None` when nothing was buffered.
    async fn poll_parent(&self, buf: &mut [u8]) -> Result<Option<usize>, NetworkError> {
        let coord_addr = self.parent_address()?;
        match self.mac.poll_data(coord_addr, buf).await {
            Ok(data) => {
                // IEEE 802.15.4 7.2.1.1.3: the parent holds more for us
                if data.frame_pending {
                    self.poll_request.signal();
                }
                Ok(Some(data.len))
            }
            Err(MacError::NoData) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Poll the parent once (MLME-POLL, 3.6.6) and process the retrieved NWK
    /// frame, if any.
    ///
    /// A sleepy end device only receives buffered unicasts by polling.
    /// Returns `Ok(None)` when nothing was buffered or the frame carried no
    /// application data.
    pub async fn poll_nwk_frame<'a>(
        &self,
        buf: &'a mut [u8],
    ) -> Result<Option<NwkDataFrame<'a>>, NetworkError> {
        let Some(len) = self.poll_parent(buf).await? else {
            return Ok(None);
        };
        self.process_received_nwk_frame(&mut buf[..len]).await
    }

    /// Passively wait for the next inbound NWK frame and process it.
    ///
    /// For devices with `rxOnWhenIdle = TRUE`, which receive directly instead
    /// of polling the parent for buffered unicasts. Returns `Ok(None)` when
    /// the frame carried no application data.
    pub async fn receive_nwk_frame<'a>(
        &self,
        buf: &'a mut [u8],
    ) -> Result<Option<NwkDataFrame<'a>>, NetworkError> {
        let indication = self.mac.receive(buf).await?;
        self.process_received_nwk_frame(&mut buf[..indication.len])
            .await
    }

    /// Decrypt one inbound NWK frame and hand NWK commands to the NWK layer.
    async fn process_received_nwk_frame<'a>(
        &self,
        frame_buf: &'a mut [u8],
    ) -> Result<Option<NwkDataFrame<'a>>, NetworkError> {
        let cx = SecurityContext::get();
        let nwk_frame = cx.decrypt_nwk_frame_in_place(frame_buf)?;

        match nwk_frame {
            NwkFrame::Data(data_frame) => {
                self.learn_neighbor_ieee_address(&data_frame.header);
                Ok(Some(data_frame))
            }
            // NWK command frames (link status, route requests, rejoin, ...) ride
            // the same receive path; let the NWK layer process them, then report
            // "no data" so the APS/ZDO caller skips this frame
            NwkFrame::NwkCommand(command_frame) => {
                self.learn_neighbor_ieee_address(&command_frame.header);
                self.handle_nwk_command(&command_frame.header, command_frame.command)
                    .await;
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    /// Process an inbound NWK command frame (3.4).
    ///
    /// Scaffolding extension point: every NWK command variant is matched so a
    /// handler can be filled in. Most are not yet acted upon — they are logged
    /// and ignored. Returning unit keeps the caller's receive loop simple; add
    /// a result type here if a handler needs to surface failures.
    async fn handle_nwk_command(&self, header: &NwkHeader<'_>, command: Command<'_>) {
        match command {
            // routing (3.4.1-3.4.2): a sleepy end device routes via its parent,
            // so route discovery is currently a no-op
            Command::RouteRequest(_) => defmt_or_log::trace!("[NWK] route request (ignored)"),
            Command::RouteReply(_) => defmt_or_log::trace!("[NWK] route reply (ignored)"),
            Command::RouteRecord(_) => defmt_or_log::trace!("[NWK] route record (ignored)"),
            // network maintenance (3.4.3, 3.4.9, 3.4.10)
            Command::NetworkStatus(_) => defmt_or_log::trace!("[NWK] network status (ignored)"),
            Command::NetworkReport(_) => defmt_or_log::trace!("[NWK] network report (ignored)"),
            Command::NetworkUpdate(_) => defmt_or_log::trace!("[NWK] network update (ignored)"),
            Command::Leave(leave) => self.handle_leave_command(header, &leave).await,
            // rejoin (3.4.6–3.4.7): a request is parent-side only; a response
            // is handed to the rejoin procedure waiting for it, which may be
            // driven by another task than this receive path
            Command::RejoinRequest(_) => defmt_or_log::trace!("[NWK] rejoin request (ignored)"),
            Command::RejoinResponse(response) => {
                defmt_or_log::debug!(
                    "[NWK] rejoin response: address={:?}, status={:#04x}",
                    response.network_address,
                    response.status
                );
                // the address the parent hands out (3.4.7.3.1) is stored by
                // the rejoin itself, once the radio filters on it
                self.rejoin_response.signal(response);
            }
            // link management (3.4.8, 3.4.13)
            Command::LinkStatus(_) => defmt_or_log::trace!("[NWK] link status (ignored)"),
            Command::LinkPowerDelta(_) => defmt_or_log::trace!("[NWK] link power delta (ignored)"),
            // end-device timeout requests are parent-side only (3.4.11)
            Command::EndDeviceTimeoutRequest(_) => {
                defmt_or_log::trace!("[NWK] end-device timeout request (ignored)");
            }
            // 3.6.10.2: on success store the parent information bitmask and
            // the negotiated timeout, otherwise the parent keeps its default
            Command::EndDeviceTimeoutResponse(response) => {
                let pending = self
                    .pending_timeout_request
                    .swap(NO_PENDING_TIMEOUT, Ordering::Relaxed);
                if response.status == EndDeviceTimeoutResponse::STATUS_SUCCESS
                    && pending != NO_PENDING_TIMEOUT
                {
                    self.nib()
                        .update_parent_information(|value| *value = response.parent_information);
                    self.negotiated_timeout.store(pending, Ordering::Relaxed);
                    // the parent restarted its timeout counter for this device
                    // (3.6.10.5), so the local one follows (3.6.10.6)
                    self.refresh_parent_timeout();
                    defmt_or_log::debug!(
                        "[NWK] end-device timeout accepted: enum={}, parent_information={:#04x}",
                        pending,
                        response.parent_information
                    );
                } else {
                    defmt_or_log::warn!(
                        "[NWK] end-device timeout response rejected or unexpected (status={:#04x})",
                        response.status
                    );
                }
                // hand it to a keepalive waiting for it (3.6.10.3)
                self.timeout_response.signal(response);
            }
            Command::Reserved(id) => {
                defmt_or_log::trace!("[NWK] reserved command {:#04x} (ignored)", id);
            }
        }
    }

    /// Process an inbound Leave command frame (3.6.1.10.3).
    ///
    /// TODO: a router receiving a notification from its parent with the remove
    /// children sub-field set must rebroadcast the leave to its own children.
    async fn handle_leave_command(&self, header: &NwkHeader<'_>, leave: &Leave) {
        let options = leave.command_options;
        let is_from_parent = self
            .parent_short_address()
            .is_ok_and(|parent| parent == header.source);

        if !options.request() {
            // notification: the sender left the network on its own initiative —
            // it is no longer a neighbor regardless of the rejoin flag
            self.nib().update_neighbor_table(|table| {
                table.retain(|n| n.network_address != header.source);
            });

            if is_from_parent {
                // our parent has dropped us: we are no longer on the network,
                // and the indication carries a NULL device address (3.6.1.10.3)
                self.nib().update_extended_panid(|value| *value = 0);
                defmt_or_log::info!("[NWK] removed by parent (leave notification)");
                self.leave_indication.signal(NlmeLeaveIndication {
                    device_address: None,
                    rejoin: options.rejoin(),
                });
            } else {
                defmt_or_log::debug!(
                    "[NWK] neighbor {:?} left the network (rejoin={})",
                    header.source_ieee,
                    options.rejoin()
                );
                self.leave_indication.signal(NlmeLeaveIndication {
                    device_address: header.source_ieee,
                    rejoin: options.rejoin(),
                });
            }
            return;
        }

        // request == 1: someone is asking us to leave (3.6.1.10.3.1). A leave
        // request is sent by the parent itself, so its NWK source address is
        // the sender the spec tests
        let from_parent = self
            .parent_short_address()
            .is_ok_and(|parent| parent == header.source);
        if !self.accepts_leave_request(header.destination, from_parent) {
            return;
        }

        if let Err(e) = self
            .leave_network(options.remove_children(), options.rejoin())
            .await
        {
            defmt_or_log::warn!("[NWK] failed to announce leave: {:?}", e);
        }

        // 3.2.2.19: removed by another device, so the indication carries a NULL
        // device address; with the rejoin flag it asks the higher layer to come
        // back onto the network (3.6.1.10.4)
        self.leave_indication.signal(NlmeLeaveIndication {
            device_address: None,
            rejoin: options.rejoin(),
        });
    }

    /// Validate a leave request against 3.6.1.10.3.1, which governs both the
    /// NWK Leave (request) command and the ZDO Mgmt_Leave_req.
    ///
    /// `destination` is the address the request was addressed to.
    /// `from_parent` says whether it reached this device over the parent link:
    /// the spec tests the MAC source address of the delivering frame, which is
    /// the parent for anything a child receives — not the originator of a
    /// relayed ZDP request.
    pub fn accepts_leave_request(&self, destination: ShortAddress, from_parent: bool) -> bool {
        // step 1: the coordinator never leaves, and a broadcast request is
        // dropped without further processing
        if self.nib().network_address() == NWK_COORDINATOR_ADDRESS
            || destination.0 >= NWK_BROADCAST_ADDRESS_MIN
        {
            defmt_or_log::trace!(
                "[NWK] leave request dropped (coordinator or broadcast destination)"
            );
            return false;
        }

        // step 2: a router honors any sender while nwkLeaveRequestAllowed is
        // set, ignoring the neighbor relationship
        if self.nib().capability_information().device_type() {
            let allowed = self.nib().leave_request_allowed();
            if !allowed {
                defmt_or_log::trace!(
                    "[NWK] leave request refused (nwkLeaveRequestAllowed is FALSE)"
                );
            }
            return allowed;
        }

        // step 3: an end device is only removed by its parent
        if !from_parent {
            defmt_or_log::trace!("[NWK] leave request refused (sender is not our parent)");
        }
        from_parent
    }

    /// 3.2.2.18
    ///
    /// Only self-removal (`device_address` `None` or this device's own IEEE
    /// address) is implemented: removing a child requires acting as its
    /// parent, which this stack does not yet support.
    pub async fn leave(&self, request: NlmeLeaveRequest) -> NlmeLeaveConfirm {
        if self.nib().network_address() == NWK_UNASSIGNED_ADDRESS {
            return NlmeLeaveConfirm {
                status: NlmeLeaveStatus::InvalidRequest,
                device_address: request.device_address,
            };
        }

        let is_self = request
            .device_address
            .is_none_or(|addr| addr == *self.nib().ieee_address());
        if !is_self {
            return NlmeLeaveConfirm {
                status: NlmeLeaveStatus::UnknownDevice,
                device_address: request.device_address,
            };
        }

        let status = match self
            .leave_network(request.remove_children, request.rejoin)
            .await
        {
            Ok(()) => NlmeLeaveStatus::Success,
            Err(_) => NlmeLeaveStatus::MacError,
        };
        NlmeLeaveConfirm {
            status,
            device_address: None,
        }
    }

    /// 3.6.1.10.1 + 3.6.1.10.4: announce this device's own removal from the
    /// network, then apply the local leave procedure.
    ///
    /// The local leave runs whether or not the announcement made it onto the
    /// air; the transmit result only feeds the NLME-LEAVE.confirm status.
    async fn leave_network(&self, remove_children: bool, rejoin: bool) -> Result<(), NetworkError> {
        let result = self.announce_leave(remove_children, rejoin).await;
        self.local_leave(rejoin);
        result
    }

    /// 3.6.1.10.1: transmit this device's own leave command frame, with the
    /// request sub-field set to 0 — a notification, never a request addressed
    /// to someone else.
    async fn announce_leave(
        &self,
        remove_children: bool,
        rejoin: bool,
    ) -> Result<(), NetworkError> {
        let is_router_or_coordinator = self.nib().capability_information().device_type()
            || self.nib().network_address() == NWK_COORDINATOR_ADDRESS;

        let mut buf = [0u8; 64];
        if is_router_or_coordinator {
            let command = Command::Leave(Leave {
                command_options: LeaveCommandOptions(0)
                    .set_remove_children(remove_children)
                    .set_rejoin(rejoin),
            });
            let len = self.build_nwk_command_frame(
                ShortAddress(NWK_BROADCAST_ALL),
                command,
                true,
                &mut buf,
            )?;
            // read out before the `.await` below — held across it, this
            // guard would deadlock against a concurrent write of this field
            let pan_id = self.nib().panid();
            self.mac
                .transmit_data(
                    Address::Short(PanId(pan_id), MacShortAddress(NWK_BROADCAST_ALL)),
                    &buf[..len],
                )
                .await?;
            return Ok(());
        }

        // an end device unicasts to its parent and sends the remove children
        // sub-field as 0; only the rejoin flag is carried over
        let command = Command::Leave(Leave {
            command_options: LeaveCommandOptions(0).set_rejoin(rejoin),
        });
        let len =
            self.build_nwk_command_frame(self.parent_short_address()?, command, true, &mut buf)?;
        let result = self
            .mac
            .transmit_data(self.parent_address()?, &buf[..len])
            .await;
        // 3.6.1.10.1: an end device clears the extended PAN id right after
        // transmitting, ahead of the rest of the local leave process
        self.nib().update_extended_panid(|value| *value = 0);
        result.map_err(Into::into)
    }

    /// 3.6.1.10.4: the local half of the leave procedure.
    fn local_leave(&self, rejoin: bool) {
        if rejoin {
            // step 1: with Rejoin set the NIB is kept, so the remembered
            // network is still there for a later NLME-JOIN.request with
            // `RejoinNetwork::NwkRejoin`; driving that is the higher layer's
            // call, which the NLME-LEAVE.indication/confirm hands it
            defmt_or_log::info!("[NWK] left the network, rejoin requested");
            return;
        }

        self.clear_nib_on_leave();
    }

    /// 3.6.1.10.4 (Rejoin = FALSE): clear the NIB attributes describing
    /// network membership, leaving the device unjoined.
    fn clear_nib_on_leave(&self) {
        let nib = self.nib();
        nib.update_neighbor_table(|value| value.clear());
        nib.update_route_table(|value| value.clear());
        nib.update_manager_addr(|value| *value = 0x0000);
        nib.update_update_id(|value| *value = 0x00);
        nib.update_network_address(|value| *value = NWK_UNASSIGNED_ADDRESS);
        nib.update_channel_in_use(|value| *value = 0);
        nib.update_group_idtable(|value| value.clear());
        nib.update_extended_panid(|value| *value = 0);
        nib.update_route_record_table(|value| value.clear());
        nib.update_is_concentrator(|value| *value = false);
        nib.update_concentrator_radius(|value| *value = 0);
        nib.update_security_material_set(|value| value.clear());
        // the counters are keyed by key sequence number, so they die with the keys
        nib.update_incoming_frame_counters(|value| value.clear());
        nib.update_active_key_seq_number(|value| *value = 0x00);
        nib.update_address_map(|value| value.clear());
        nib.update_panid(|value| *value = 0xffff);
        nib.update_tx_total(|value| *value = 0);
        nib.update_parent_information(|value| *value = 0x00);
    }

    /// 3.2.2.3
    pub async fn network_discovery(
        &self,
        channels: core::ops::Range<u8>,
        duration: u8,
    ) -> Result<NlmeNetworkDiscoveryConfirm, NetworkError> {
        let scan_result = self
            .mac
            .scan_network(ScanType::Active, channels, duration)
            .await?;

        // populate the neighbor table with mandatory fields (Table 3-63)
        // and optional discovery-time fields (Table 3-64)
        let neighbors = scan_result
            .pan_descriptor
            .iter()
            .filter_map(|pd| match pd.coord_address {
                Address::Short(_pan_id, short_address) => Some(NwkNeighbor {
                    // a beacon carries no IEEE address; learned later from
                    // received frames
                    extended_address: IeeeAddress(0),
                    network_address: ShortAddress(short_address.0),
                    device_type: if short_address.0 == NWK_COORDINATOR_ADDRESS {
                        DeviceType::Coordinator
                    } else {
                        DeviceType::Router
                    },
                    rx_on_when_idle: false,
                    end_device_configuration: 0,
                    relationship: relationship::NONE,
                    lqi: pd.link_quality,
                    outgoing_cost: 0,
                    age: 0,
                    keepalive_received: false,
                    // Table 3-64: optional discovery-time fields
                    extended_pan_id: pd.zigbee_beacon.extended_pan_id,
                    logical_channel: pd.channel,
                    depth: pd.zigbee_beacon.stack_profile.device_depth(),
                    permit_joining: pd.superframe_spec.association_permit,
                    // a device is a potential parent if it can accept a child of
                    // either type; select_parent_candidates applies the
                    // join-type-specific capacity check (Table 3-64)
                    potential_parent: u8::from(
                        pd.zigbee_beacon.stack_profile.router_capacity()
                            || pd.zigbee_beacon.stack_profile.end_device_capacity()
                            || short_address.0 == NWK_COORDINATOR_ADDRESS,
                    ),
                    router_capacity: pd.zigbee_beacon.stack_profile.router_capacity(),
                    end_device_capacity: pd.zigbee_beacon.stack_profile.end_device_capacity(),
                    update_id: pd.zigbee_beacon.update_id,
                    pan_id: pd.coord_pan_id.0,
                }),
                Address::Extended(_, _) => None,
            });
        let neighbor_table = collect_discovery_neighbors(neighbors);

        self.nib()
            .update_neighbor_table(|value| *value = StorageVec(neighbor_table));

        // build network descriptors for the confirm primitive
        let network_descriptors = scan_result.pan_descriptor.into_iter().map(From::from);
        Ok(NlmeNetworkDiscoveryConfirm::from_descriptors(
            network_descriptors,
        ))
    }

    /// 3.2.2.5
    #[allow(clippy::unused_async)]
    pub async fn network_formation(
        &self,
        _request: NlmeNetworkFormationRequest,
    ) -> NlmeNetworkFormationConfirm {
        todo!()
    }

    /// 3.2.2.7
    // figure 3-39
    #[allow(clippy::unused_async, clippy::unused_async_trait_impl)]
    pub async fn permit_joining(
        &self,
        _request: NlmePermitJoiningRequest,
    ) -> NlmePermitJoiningConfirm {
        NlmePermitJoiningConfirm {
            status: NlmeJoinStatus::InvalidRequest,
        }
    }

    /// 3.2.2.9
    #[allow(clippy::unused_async)]
    pub async fn start_router(&self, _request: NlmeStartRouterRequest) -> NlmeStartRouterConfirm {
        todo!()
    }

    /// 3.2.2.11
    #[allow(clippy::unused_async)]
    pub async fn ed_scan(&self, _request: NlmeEdScanRequest) -> NlmeEdScanConfirm {
        todo!()
    }

    /// 3.2.2.13
    // the association candidate loop is a single state machine; splitting it
    // up would scatter the 3.6.1.4.1.1 bookkeeping across functions
    #[allow(clippy::too_many_lines)]
    pub async fn join(&self, request: NlmeJoinRequest) -> NlmeJoinConfirm {
        if request.rejoin_network == RejoinNetwork::NwkRejoin {
            return self.nwk_rejoin(request).await;
        }
        let fail = Self::join_failure;

        // validate the request (3.2.2.13.3); orphan (0x01) and channel
        // change (0x03) are not yet implemented
        if request.rejoin_network != RejoinNetwork::Association {
            return fail(NlmeJoinStatus::InvalidRequest);
        }

        // a device already joined must not re-associate (3.6.1.4.1.1)
        if self.nib().network_address() != 0xffff {
            return fail(NlmeJoinStatus::InvalidRequest);
        }

        // parent selection (3.6.1.4.1.1): reset nwkParentInformation before
        // searching, per spec
        self.reset_parent_negotiation();

        let join_as_router = request.capability_information.device_type();

        let candidates = self.select_parent_candidates(request.extended_pan_id, join_as_router);

        if candidates.is_empty() {
            // select_parent_candidates already logged why
            return fail(NlmeJoinStatus::NotPermitted);
        }

        defmt_or_log::debug!("[NWK-JOIN] neighbor candidates: {:?}", candidates);

        // build MAC CapabilityInformation from NWK CapabilityInformation
        // bitmap (Table 3-62)
        let mac_caps = Self::build_mac_capabilities(&request.capability_information);

        // 3.6.1.4.1.1: the capability information shall be stored as the
        // value of the nwkCapabilityInformation NIB attribute
        self.nib()
            .update_capability_information(|value| *value = request.capability_information);

        // try each candidate in order (3.6.1.4.1.1)
        let mut last_status = NlmeJoinStatus::NotPermitted;

        for &candidate_idx in &candidates {
            let table = self.nib().neighbor_table();
            let neighbor = &table[candidate_idx];
            let channel = neighbor.logical_channel;
            let pan_id = PanId(neighbor.pan_id);
            // the network's own EPID, learned from this candidate's beacon: a
            // join request may name the wildcard 0, and the NIB has to end up
            // with the network actually joined (3.6.1.4.1.1)
            let joined_epid = neighbor.extended_pan_id;
            let dest = Address::Short(pan_id, MacShortAddress(neighbor.network_address.0));
            drop(table);

            match self.mac.associate(channel, dest, mac_caps).await {
                Ok(response) => {
                    match response.status {
                        AssociationStatus::Successful => {
                            let assigned_addr = response.association_address;
                            self.nib()
                                .update_network_address(|value| *value = assigned_addr.0);
                            self.nib()
                                .update_ieee_address(|value| *value = response.device_address);
                            self.nib()
                                .update_extended_panid(|value| *value = joined_epid.0);
                            self.nib().update_panid(|value| *value = pan_id.0);

                            // read parent fields before the clearing loop
                            // zeroes them (3.6.1.4.1.1)
                            let parent_update_id =
                                self.nib().neighbor_table()[candidate_idx].update_id;
                            let parent_channel =
                                self.nib().neighbor_table()[candidate_idx].logical_channel;
                            self.nib()
                                .update_update_id(|value| *value = parent_update_id);
                            self.nib()
                                .update_channel_in_use(|value| *value = parent_channel);

                            // TODO: retain only entries belonging to the joined
                            // network
                            self.nib().update_neighbor_table(|table| {
                                table[candidate_idx].relationship = relationship::PARENT;
                            });
                            self.forget_discovered_networks();

                            // the radio needs no second configure: the
                            // association applied the announced capability
                            // itself, so nothing can fail between the nib
                            // holding this network and the confirm
                            return NlmeJoinConfirm {
                                status: NlmeJoinStatus::Success,
                                network_address: assigned_addr,
                                // the request may name the wildcard: the
                                // confirm names the network actually joined
                                extended_pan_id: joined_epid,
                                channel: parent_channel,
                                enhanced_beacon_type: false,
                                mac_interface_index: 0u8,
                            };
                        }
                        AssociationStatus::NetworkAtCapacity => {
                            // mark this neighbor as not a potential parent so
                            // we don't retry (3.6.1.4.1.1)
                            self.nib().update_neighbor_table(|table| {
                                table[candidate_idx].potential_parent = 0;
                            });
                            last_status = NlmeJoinStatus::PanAtCapacity;
                        }
                        AssociationStatus::AccessDenied => {
                            self.nib().update_neighbor_table(|table| {
                                table[candidate_idx].potential_parent = 0;
                            });
                            last_status = NlmeJoinStatus::PanAccessDenied;
                        }
                        // other status codes are treated as a generic MAC-level failure
                        _ => {
                            last_status = NlmeJoinStatus::MacError;
                        }
                    }
                }
                Err(_mac_err) => {
                    last_status = NlmeJoinStatus::MacError;
                }
            }
        }

        // all candidates exhausted
        fail(last_status)
    }

    /// NLME-JOIN.request with `RejoinNetwork::NwkRejoin` (3.6.1.4.2).
    ///
    /// Reconnects to a network this device remembers — extended PAN id,
    /// network key — by unicasting a Rejoin Request (3.4.6) and waiting for
    /// the Rejoin Response (3.4.7). The remembered parent is tried first; if
    /// it does not answer, `request.scan_channels` are scanned for another
    /// router of the same network to rejoin through, which may operate on a
    /// different channel. Without scan channels, the routers of the network
    /// found by the last discovery are tried instead.
    ///
    /// `request.security_enabled` selects the rejoin flavour: `true` secures
    /// the Rejoin Request with the active network key (Secure Rejoin,
    /// 4.6.3.3.1), `false` sends it unsecured (Trust Center Rejoin,
    /// 4.6.3.3.2) for a device that no longer holds the key — the caller is
    /// then responsible for obtaining the current network key from the Trust
    /// Center.
    async fn nwk_rejoin(&self, request: NlmeJoinRequest) -> NlmeJoinConfirm {
        let fail = Self::join_failure;

        // a rejoin only makes sense against a network this device already
        // remembers (BDB 7.1 step 4 only reaches here when
        // bdbNodeIsOnANetwork is TRUE and the extended PAN id is known). A
        // leave zeroes nwkExtendedPANId (3.6.1.10.1) without ending the rejoin
        // path, so an unknown extended PAN id takes the requested one
        let remembered_epid = *self.nib().extended_panid();
        if self.nib().network_address() == 0xffff
            || (remembered_epid != 0
                && request.extended_pan_id.0 != 0
                && remembered_epid != request.extended_pan_id.0)
        {
            return fail(NlmeJoinStatus::InvalidRequest);
        }

        // a wildcard rejoin names the network this device remembers and holds
        // a key to; resolving it here keeps candidate selection and the
        // confirm pinned to that network rather than to any discovered one
        let request = if request.extended_pan_id.0 == 0 && remembered_epid != 0 {
            NlmeJoinRequest {
                extended_pan_id: IeeeAddress(remembered_epid),
                ..request
            }
        } else {
            request
        };

        // whether joining or rejoining, nwkParentInformation is reset
        // (3.2.2.13.3)
        self.reset_parent_negotiation();
        self.nib()
            .update_capability_information(|value| *value = request.capability_information);

        // the remembered parent needs no scan: try it before the discovery
        // below rebuilds the neighbor table from fresh beacons
        let mut last_status = NlmeJoinStatus::InvalidRequest;
        let remembered_parent = self.parent_short_address().ok();
        if let Some(parent) = remembered_parent {
            match self.rejoin_via_parent(parent, &request).await {
                Ok(response) => {
                    let channel = self.parent_channel();
                    return self.rejoin_confirm(response, &request, channel).await;
                }
                Err(status) => {
                    defmt_or_log::debug!("[NWK-REJOIN] remembered parent failed ({:?})", status);
                    last_status = status;
                }
            }
        }

        let scanning = !request.scan_channels.is_empty();
        if scanning {
            defmt_or_log::debug!(
                "[NWK-REJOIN] scanning {:?} for another parent",
                request.scan_channels
            );
            if let Err(e) = self
                .network_discovery(request.scan_channels.clone(), request.scan_duration)
                .await
            {
                defmt_or_log::warn!("[NWK-REJOIN] scan failed: {:?}", e);
                return fail(NlmeJoinStatus::MacError);
            }
        }

        // without a scan the table is unchanged, so the remembered parent
        // already failed
        let tried = remembered_parent.filter(|_| !scanning);
        let join_as_router = request.capability_information.device_type();
        let candidates: heapless::Vec<usize, 16> = self
            .select_rejoin_candidates(request.extended_pan_id, join_as_router)
            .into_iter()
            .filter(|&idx| tried != Some(self.nib().neighbor_table()[idx].network_address))
            .collect();
        if candidates.is_empty() {
            if !scanning {
                return fail(last_status);
            }
            defmt_or_log::warn!("[NWK-REJOIN] no parent candidate found");
            return fail(NlmeJoinStatus::NotPermitted);
        }

        for candidate_idx in candidates {
            let Some((parent, channel)) = self.adopt_parent(candidate_idx).await else {
                continue;
            };
            match self.rejoin_via_parent(parent, &request).await {
                Ok(response) => return self.rejoin_confirm(response, &request, channel).await,
                Err(status) => {
                    defmt_or_log::debug!(
                        "[NWK-REJOIN] candidate {:?} failed ({:?})",
                        parent,
                        status
                    );
                    last_status = status;
                }
            }
        }

        fail(last_status)
    }

    /// One Rejoin Request/Response exchange with `parent` (3.4.6, 3.4.7).
    async fn rejoin_via_parent(
        &self,
        parent: ShortAddress,
        request: &NlmeJoinRequest,
    ) -> Result<RejoinResponse, NlmeJoinStatus> {
        let command = Command::RejoinRequest(RejoinRequest {
            // the Capability Information bit layout (Table 3-62) is shared
            // with `nwk::nib::CapabilityInformation`
            capability_information: rejoin_request::CapabilityInformation(
                request.capability_information.0,
            ),
        });

        let mut buf = [0u8; 128];
        let len = self
            .build_nwk_command_frame(parent, command, request.security_enabled, &mut buf)
            .map_err(|_| NlmeJoinStatus::MacError)?;
        let parent_addr = self
            .parent_address()
            .map_err(|_| NlmeJoinStatus::InvalidRequest)?;

        // arm before transmitting: the response is delivered by the receive
        // path, which may be this procedure's own poll or a concurrent loop
        self.rejoin_response.reset();
        self.mac
            .transmit_data(parent_addr, &buf[..len])
            .await
            .map_err(|_| NlmeJoinStatus::MacError)?;

        let response = self
            .await_rejoin_response(REJOIN_RESPONSE_POLL_ATTEMPTS)
            .await
            .ok_or(NlmeJoinStatus::MacError)?;

        match response.status {
            status if status == u8::from(AssociationStatus::Successful) => Ok(response),
            status if status == u8::from(AssociationStatus::NetworkAtCapacity) => {
                Err(NlmeJoinStatus::PanAtCapacity)
            }
            status if status == u8::from(AssociationStatus::AccessDenied) => {
                Err(NlmeJoinStatus::PanAccessDenied)
            }
            _ => Err(NlmeJoinStatus::MacError),
        }
    }

    /// Build the successful NLME-JOIN.confirm of a rejoin (3.2.2.15).
    async fn rejoin_confirm(
        &self,
        response: RejoinResponse,
        request: &NlmeJoinRequest,
        channel: u8,
    ) -> NlmeJoinConfirm {
        // the parent may hand out an address other than the one the device
        // rejoined with (3.4.7.3.1): the hardware filter takes it before the
        // nib does, so a failed configure leaves both on the old one
        if self
            .mac
            .configure(MacConfig {
                rx_on_when_idle: Some(request.capability_information.receiver_on_when_idle()),
                ..MacConfig::short_address(response.network_address)
            })
            .await
            .is_err()
        {
            return Self::join_failure(NlmeJoinStatus::MacError);
        }
        self.nib()
            .update_network_address(|value| *value = response.network_address.0);
        self.forget_discovered_networks();
        // 3.2.2.13.3: nwkExtendedPANId names the network we are on again. a
        // rejoin request may carry the wildcard 0, which must not erase the
        // EPID the join stored
        if request.extended_pan_id.0 != 0 {
            self.nib()
                .update_extended_panid(|value| *value = request.extended_pan_id.0);
        }
        // only a parent that accepted the rejoin moves the device to its channel
        self.nib().update_channel_in_use(|value| *value = channel);

        NlmeJoinConfirm {
            status: NlmeJoinStatus::Success,
            network_address: response.network_address,
            extended_pan_id: request.extended_pan_id,
            channel,
            enhanced_beacon_type: false,
            mac_interface_index: 0u8,
        }
    }

    /// Make the neighbor at `candidate_idx` this device's parent and tune the
    /// radio to its channel, returning its address and channel.
    ///
    /// A rejoin may land on a router other than the remembered parent, and the
    /// network may meanwhile have moved to another channel (3.6.1.4.2).
    async fn adopt_parent(&self, candidate_idx: usize) -> Option<(ShortAddress, u8)> {
        let nib = self.nib();
        let (parent, channel, pan_id, update_id) = {
            let table = nib.neighbor_table();
            let neighbor = table.get(candidate_idx)?;
            (
                neighbor.network_address,
                neighbor.logical_channel,
                neighbor.pan_id,
                neighbor.update_id,
            )
        };

        {
            // only the old and the new parent change relationship, so touching
            // rows that already hold the right value would rewrite the table
            let mut table = nib.neighbor_table_mut();
            for index in 0..table.len() {
                let wanted = if index == candidate_idx {
                    relationship::PARENT
                } else {
                    relationship::NONE
                };
                if table.get(index).is_some_and(|n| n.relationship == wanted) {
                    continue;
                }
                table.update(index, |neighbor| neighbor.relationship = wanted);
            }
        }
        nib.update_panid(|value| *value = pan_id);
        nib.update_update_id(|value| *value = update_id);
        // the network may have changed its pan id as well as its channel
        // (3.6.1.4.2), and the filter has to follow both
        self.mac
            .configure(MacConfig {
                channel: Some(channel),
                pan_id: Some(PanId(pan_id)),
                ..MacConfig::default()
            })
            .await
            .ok()?;

        Some((parent, channel))
    }

    /// Wait for the receive path to deliver the Rejoin Response (3.4.7).
    ///
    /// Polls the parent itself, as the receive loop is not running yet
    /// during a rejoin.
    async fn await_rejoin_response(&self, attempts: u8) -> Option<RejoinResponse> {
        let mut buf = [0u8; 128];
        select! {
            response = self.rejoin_response.wait() => Some(response),
            polled = self.poll_parent_until_data(&mut buf, attempts) => {
                if polled.is_ok() {
                    defmt_or_log::debug!("[NWK-REJOIN] polled data frame dropped");
                }
                // the response may have arrived in the poll that ended the polling
                self.rejoin_response.try_take()
            }
        }
    }

    /// Poll the parent until it delivers an NWK data frame and return it
    /// (3.6.6).
    ///
    /// NWK commands are processed on the way. Gives up with
    /// [`MacError::NoData`] after `attempts` polls, which are spaced by the
    /// MAC response wait time.
    pub async fn poll_parent_until_data<'a>(
        &self,
        buf: &'a mut [u8],
        attempts: u8,
    ) -> Result<NwkDataFrame<'a>, NetworkError> {
        let mut delay = self.delay.clone();
        for attempt in 0..attempts {
            if attempt > 0 {
                // IEEE 802.15.4 7.5.6.3
                delay.delay_us(RESPONSE_WAIT_US).await;
            }
            // SAFETY: `buf` is mutably borrowed once at a time
            // need to get rid of the 'a lifetime in the loop
            // &mut buf is still guaranteed within 'a
            let buf = unsafe { slice::from_raw_parts_mut(buf.as_mut_ptr(), buf.len()) };
            match self.poll_nwk_frame(buf).await {
                Ok(Some(data_frame)) => return Ok(data_frame),
                // keep polling: nothing buffered, a NWK command frame, ambient
                // traffic a pre-key joiner cannot decode or an unacknowledged poll
                Ok(None) => (),
                Err(
                    e @ (NetworkError::SecurityError(_)
                    | NetworkError::ParseError
                    | NetworkError::MacError(MacError::NoAck)),
                ) => {
                    defmt_or_log::debug!("[NWK-POLL] poll attempt failed: {:?}", e);
                }
                Err(e) => return Err(e),
            }
        }

        Err(NetworkError::MacError(MacError::NoData))
    }

    /// Broadcast an NWK data frame (3.6.5).
    ///
    /// Wraps `payload` in a NWK header addressed to `destination` and
    /// transmits it as a MAC broadcast.
    ///
    /// When `secure` is true the NWK frame is encrypted with the
    /// active network key.
    pub async fn broadcast_data(
        &self,
        destination: ShortAddress,
        secure: bool,
        payload: &[u8],
    ) -> Result<(), NetworkError> {
        let mut buf = [0u8; 256];
        let total_len = self.build_nwk_data_frame(destination, secure, payload, &mut buf)?;
        // 3.6.5: a sleepy end device unicasts broadcasts to its parent,
        // which relays them into the network on its behalf
        self.transmit_via_parent(&buf[..total_len]).await
    }

    /// Send an NWK data frame to a specific destination (3.6.3).
    ///
    /// Wraps `payload` in a NWK header addressed to `destination` and
    /// transmits it via the parent (for end devices) or directly.
    ///
    /// When `secure` is true the NWK frame is encrypted with the
    /// active network key.
    pub async fn send_data(
        &self,
        destination: ShortAddress,
        secure: bool,
        payload: &[u8],
    ) -> Result<(), NetworkError> {
        let mut buf = [0u8; 256];
        let total_len = self.build_nwk_data_frame(destination, secure, payload, &mut buf)?;
        // end devices route via parent
        self.transmit_via_parent(&buf[..total_len]).await
    }
}

fn collect_discovery_neighbors<const N: usize>(
    neighbors: impl Iterator<Item = NwkNeighbor>,
) -> heapless::Vec<NwkNeighbor, N> {
    let mut table: heapless::Vec<NwkNeighbor, N> = heapless::Vec::new();
    for mut neighbor in neighbors {
        if let Some(existing) = table.iter_mut().find(|existing| {
            existing.extended_pan_id == neighbor.extended_pan_id
                && existing.pan_id == neighbor.pan_id
                && existing.logical_channel == neighbor.logical_channel
                && existing.network_address == neighbor.network_address
        }) {
            // Refresh beacon fields, retaining the best observed link quality.
            neighbor.lqi = neighbor.lqi.max(existing.lqi);
            *existing = neighbor;
        } else if let Err(neighbor) = table.push(neighbor) {
            // A scan may exceed the table capacity; prefer stronger links to
            // keeping whichever beacons happened to arrive first.
            if let Some(weakest) = table.iter_mut().min_by_key(|entry| entry.lqi)
                && neighbor.lqi > weakest.lqi
            {
                *weakest = neighbor;
            }
        }
    }
    table
}

#[cfg(test)]
mod tests {
    use core::future::Future;

    use zigbee_mac::AssociationStatus;
    use zigbee_mac::mlme::AssociationResponse;
    use zigbee_mac::mlme::MacConfig;
    use zigbee_mac::mlme::MacError;
    use zigbee_mac::mlme::ScanResult;
    use zigbee_mac::mlme::ScanType;

    use zigbee_mac::ExtendedAddress;
    use zigbee_mac::mlme::A_MAX_FRAME_RETRIES;
    use zigbee_mac::mock::MockRadio;
    use zigbee_mac::radio::RadioConfig;
    use zigbee_mac::radio::TxOutcome;

    use super::*;
    // tests share a global NIB singleton — serialize against every other
    // module that touches it, not just this one
    use crate::TEST_MUTEX;

    // minimal async block_on: the mock futures resolve immediately, so only
    // the test delay's single yield is ever pending
    fn block_on<F: Future>(f: F) -> F::Output {
        use core::pin::pin;
        use core::task::Context;
        use core::task::Poll;
        use core::task::RawWaker;
        use core::task::RawWakerVTable;
        use core::task::Waker;

        fn noop(_: *const ()) {}
        fn clone(p: *const ()) -> RawWaker {
            RawWaker::new(p, &VTABLE)
        }
        static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);

        let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) };
        let mut cx = Context::from_waker(&waker);
        let mut f = pin!(f);

        loop {
            if let Poll::Ready(val) = f.as_mut().poll(&mut cx) {
                return val;
            }
        }
    }

    // creates a default `NwkNeighbor` pre-filled for parent selection
    fn make_neighbor(pan_id: u16, short_addr: u16, epid: u64, lqi: u8, depth: u8) -> NwkNeighbor {
        NwkNeighbor {
            extended_address: IeeeAddress(0),
            network_address: ShortAddress(short_addr),
            device_type: if short_addr == 0 {
                DeviceType::Coordinator
            } else {
                DeviceType::Router
            },
            rx_on_when_idle: false,
            end_device_configuration: 0,
            relationship: 0x03,
            lqi,
            outgoing_cost: 0,
            age: 0,
            keepalive_received: false,
            extended_pan_id: IeeeAddress(epid),
            logical_channel: 11,
            depth,
            permit_joining: true,
            potential_parent: 1,
            router_capacity: true,
            end_device_capacity: true,
            update_id: 0,
            pan_id,
        }
    }

    fn make_nlme(
        radio: MockRadio,
    ) -> (
        std::sync::MutexGuard<'static, ()>,
        Nlme<SoftMac<MockRadio>, YieldDelay>,
    ) {
        let guard = TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        use crate::nwk::nib;
        nib::try_init();
        nib::reset();
        // the security context used by frame builders also needs the AIB
        crate::aps::aib::try_init();
        // reset() only rewrites fields with a declared default; StorageVec
        // fields (no default) persist across tests in the global NIB,
        // so clear explicitly
        nib::get_ref().update_neighbor_table(|value| *value = StorageVec::new());
        let mlme = SoftMac::new(radio.with_ieee_address(0xa4c1_0000_0000_0001));
        (guard, Nlme::new(mlme, YieldDelay))
    }

    fn default_join_request(epid: u64) -> NlmeJoinRequest {
        NlmeJoinRequest {
            extended_pan_id: IeeeAddress(epid),
            rejoin_network: RejoinNetwork::Association,
            capability_information: CapabilityInformation(0x80),
            security_enabled: false,
            scan_channels: 0..0,
            scan_duration: 0,
        }
    }

    #[test]
    fn select_parent_no_neighbors() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());
        let candidates = nlme.select_parent_candidates(IeeeAddress(0x1234), false);
        assert!(candidates.is_empty());
    }

    #[test]
    fn select_parent_filters_by_extended_pan_id() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());

        let mut table = StorageVec::new();
        // neighbor on the correct network
        table
            .push(make_neighbor(0xAAAA, 0x0000, 0x1234, 200, 0))
            .unwrap();
        // neighbor on a different network
        table
            .push(make_neighbor(0xBBBB, 0x0001, 0x9999, 200, 0))
            .unwrap();
        nlme.nib().update_neighbor_table(|value| *value = table);

        let candidates = nlme.select_parent_candidates(IeeeAddress(0x1234), false);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0], 0);
    }

    #[test]
    fn select_parent_accepts_the_wildcard_extended_pan_id() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());

        let mut table = StorageVec::new();
        table
            .push(make_neighbor(0xAAAA, 0x0000, 0x1234, 200, 0))
            .unwrap();
        table
            .push(make_neighbor(0xBBBB, 0x0001, 0x5678, 200, 0))
            .unwrap();
        nlme.nib().update_neighbor_table(|value| *value = table);

        // BDB 8.2: the wildcard epid matches every discovered network
        let candidates = nlme.select_parent_candidates(IeeeAddress(0), false);
        assert_eq!(candidates.len(), 2);
    }
    #[test]
    fn wildcard_keeps_networks_whose_update_id_differs() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());

        let mut table = StorageVec::new();
        // two distinct networks, each on its own nwkUpdateId snapshot
        let mut a = make_neighbor(0xAAAA, 0x0000, 0x1234, 200, 0);
        a.update_id = 0;
        let mut b = make_neighbor(0xBBBB, 0x0001, 0x5678, 200, 0);
        b.update_id = 5;
        table.push(a).unwrap();
        table.push(b).unwrap();
        nlme.nib().update_neighbor_table(|value| *value = table);

        // nwkUpdateId is per-network (3.5.2): a stale-looking id in one
        // network must not exclude it from a wildcard scan
        let candidates = nlme.select_parent_candidates(IeeeAddress(0), false);
        assert_eq!(candidates.len(), 2);
    }
    #[test]
    fn select_parent_filters_by_link_cost() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());

        let mut table = StorageVec::new();
        // good LQI => low cost => eligible
        table
            .push(make_neighbor(0xAAAA, 0x0000, 0x1234, 200, 0))
            .unwrap();
        // bad LQI => high cost => filtered out
        table
            .push(make_neighbor(0xAAAA, 0x0001, 0x1234, 10, 0))
            .unwrap();
        nlme.nib().update_neighbor_table(|value| *value = table);

        let candidates = nlme.select_parent_candidates(IeeeAddress(0x1234), false);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0], 0);
    }

    #[test]
    fn select_parent_filters_by_end_device_capacity() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());

        let mut table = StorageVec::new();
        let mut n = make_neighbor(0xAAAA, 0x0000, 0x1234, 200, 0);
        n.end_device_capacity = false;
        table.push(n).unwrap();
        nlme.nib().update_neighbor_table(|value| *value = table);

        let candidates = nlme.select_parent_candidates(IeeeAddress(0x1234), false);
        assert!(candidates.is_empty());
    }

    #[test]
    fn select_parent_filters_by_router_capacity() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());

        let mut table = StorageVec::new();
        let mut n = make_neighbor(0xAAAA, 0x0000, 0x1234, 200, 0);
        n.router_capacity = false;
        table.push(n).unwrap();
        nlme.nib().update_neighbor_table(|value| *value = table);

        let candidates = nlme.select_parent_candidates(IeeeAddress(0x1234), true);
        assert!(candidates.is_empty());
    }

    #[test]
    fn select_parent_end_device_accepts_router_without_router_capacity() {
        // a router parent that accepts end devices but not routers
        // (router_capacity == false, end_device_capacity == true) must remain a
        // valid parent for an end-device join
        let (_guard, nlme) = make_nlme(MockRadio::acking());

        let mut table = StorageVec::new();
        let mut n = make_neighbor(0xAAAA, 0x1234, 0x1234, 200, 0);
        n.router_capacity = false;
        n.end_device_capacity = true;
        table.push(n).unwrap();
        nlme.nib().update_neighbor_table(|value| *value = table);

        let candidates = nlme.select_parent_candidates(IeeeAddress(0x1234), false);
        assert_eq!(candidates.len(), 1);
    }

    #[test]
    fn select_parent_sorts_by_depth_for_stack_profile_1() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());
        nlme.nib().update_stack_profile(|value| *value = 1);

        let mut table = StorageVec::new();
        table
            .push(make_neighbor(0xAAAA, 0x0000, 0x1234, 200, 3))
            .unwrap();
        table
            .push(make_neighbor(0xAAAA, 0x0001, 0x1234, 200, 1))
            .unwrap();
        table
            .push(make_neighbor(0xAAAA, 0x0002, 0x1234, 200, 2))
            .unwrap();
        nlme.nib().update_neighbor_table(|value| *value = table);

        let candidates = nlme.select_parent_candidates(IeeeAddress(0x1234), false);
        assert_eq!(candidates.len(), 3);
        // sorted: depth 1 (idx 1), depth 2 (idx 2), depth 3 (idx 0)
        assert_eq!(candidates[0], 1);
        assert_eq!(candidates[1], 2);
        assert_eq!(candidates[2], 0);
    }

    #[test]
    fn select_parent_prefers_the_strongest_link() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());
        nlme.nib().update_stack_profile(|value| *value = 1);

        let mut table = StorageVec::new();
        table
            .push(make_neighbor(0xAAAA, 0x0000, 0x1234, 35, 2))
            .unwrap();
        table
            .push(make_neighbor(0xAAAA, 0x0001, 0x1234, 66, 2))
            .unwrap();
        table
            .push(make_neighbor(0xAAAA, 0x0002, 0x1234, 40, 1))
            .unwrap();
        nlme.nib().update_neighbor_table(|value| *value = table);

        // stack profile 1: minimum depth first, then the strongest link
        let candidates = nlme.select_rejoin_candidates(IeeeAddress(0x1234), false);
        assert_eq!(candidates.as_slice(), &[2, 1, 0]);

        // otherwise depth is no criterion
        nlme.nib().update_stack_profile(|value| *value = 2);
        let candidates = nlme.select_rejoin_candidates(IeeeAddress(0x1234), false);
        assert_eq!(candidates.as_slice(), &[1, 2, 0]);
    }

    #[test]
    fn select_parent_filters_not_permitting_join() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());

        let mut table = StorageVec::new();
        let mut n = make_neighbor(0xAAAA, 0x0000, 0x1234, 200, 0);
        n.permit_joining = false;
        table.push(n).unwrap();
        nlme.nib().update_neighbor_table(|value| *value = table);

        let candidates = nlme.select_parent_candidates(IeeeAddress(0x1234), false);
        assert!(candidates.is_empty());
    }

    #[test]
    fn select_parent_filters_non_potential_parent() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());

        let mut table = StorageVec::new();
        let mut n = make_neighbor(0xAAAA, 0x0000, 0x1234, 200, 0);
        n.potential_parent = 0;
        table.push(n).unwrap();
        nlme.nib().update_neighbor_table(|value| *value = table);

        let candidates = nlme.select_parent_candidates(IeeeAddress(0x1234), false);
        assert!(candidates.is_empty());
    }

    #[test]
    fn select_parent_prefers_most_recent_update_id() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());

        let mut table = StorageVec::new();
        let mut n1 = make_neighbor(0xAAAA, 0x0000, 0x1234, 200, 0);
        n1.update_id = 5;
        table.push(n1).unwrap();
        let mut n2 = make_neighbor(0xAAAA, 0x0001, 0x1234, 200, 0);
        n2.update_id = 3;
        table.push(n2).unwrap();
        nlme.nib().update_neighbor_table(|value| *value = table);

        let candidates = nlme.select_parent_candidates(IeeeAddress(0x1234), false);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0], 0);
    }

    #[test]
    fn join_successful_association() {
        let radio = MockRadio::acking();
        radio.queue_association_response(
            Address::Short(PanId(0xAAAA), MacShortAddress(0x0000)),
            ExtendedAddress(0xa4c1_0000_0000_0001),
            0x1234,
            AssociationStatus::Successful,
        );

        let (_guard, nlme) = make_nlme(radio.clone());

        let mut table = StorageVec::new();
        table
            .push(make_neighbor(0xAAAA, 0x0000, 0xDEAD, 200, 0))
            .unwrap();
        nlme.nib().update_neighbor_table(|value| *value = table);

        let confirm = block_on(nlme.join(default_join_request(0xDEAD)));

        assert_eq!(confirm.status, NlmeJoinStatus::Success);
        assert_eq!(confirm.network_address.0, 0x1234);
        assert_eq!(confirm.extended_pan_id.0, 0xDEAD);
        assert_eq!(confirm.channel, 11);

        assert_eq!(nlme.nib().network_address(), 0x1234);
        assert_eq!(*nlme.nib().extended_panid(), 0xDEAD);
        assert_eq!(nlme.nib().panid(), 0xAAAA);
        assert_eq!(nlme.nib().update_id(), 0);
        assert_eq!(nlme.nib().channel_in_use(), 11);

        let table = nlme.nib().neighbor_table();
        assert_eq!(table[0].relationship, 0x00);

        // capability 0x80 is rx off when idle
        assert!(
            !radio.config().rx_on_when_idle,
            "an rx-off-when-idle join must not leave the receiver on"
        );
    }

    #[test]
    fn join_wildcard_extended_pan_id_joins_the_discovered_network() {
        let radio = MockRadio::acking();
        radio.queue_association_response(
            Address::Short(PanId(0xAAAA), MacShortAddress(0x0000)),
            ExtendedAddress(0xa4c1_0000_0000_0001),
            0x1234,
            AssociationStatus::Successful,
        );

        let (_guard, nlme) = make_nlme(radio.clone());

        let mut table = StorageVec::new();
        table
            .push(make_neighbor(0xAAAA, 0x0000, 0xDEAD, 200, 0))
            .unwrap();
        nlme.nib().update_neighbor_table(|value| *value = table);

        // BDB 8.2 steering with the wildcard epid: whatever network permits
        // the join is the one confirm and NIB end up naming
        let confirm = block_on(nlme.join(default_join_request(0)));

        assert_eq!(confirm.status, NlmeJoinStatus::Success);
        assert_eq!(confirm.extended_pan_id.0, 0xDEAD);
        assert_eq!(*nlme.nib().extended_panid(), 0xDEAD);
    }

    #[test]
    fn join_sets_nwk_update_id_from_parent() {
        let radio = MockRadio::acking();
        radio.queue_association_response(
            Address::Short(PanId(0xAAAA), MacShortAddress(0x0000)),
            ExtendedAddress(0xa4c1_0000_0000_0001),
            0x1234,
            AssociationStatus::Successful,
        );

        let (_guard, nlme) = make_nlme(radio.clone());

        let mut n = make_neighbor(0xAAAA, 0x0000, 0xDEAD, 200, 0);
        n.update_id = 7;
        let mut table = StorageVec::new();
        table.push(n).unwrap();
        nlme.nib().update_neighbor_table(|value| *value = table);

        let confirm = block_on(nlme.join(default_join_request(0xDEAD)));
        assert_eq!(confirm.status, NlmeJoinStatus::Success);
        assert_eq!(nlme.nib().update_id(), 7);
    }

    #[test]
    fn join_fails_when_no_candidates() {
        let radio = MockRadio::acking();
        let (_guard, nlme) = make_nlme(radio.clone());
        nlme.nib()
            .update_neighbor_table(|value| *value = StorageVec::new());
        let confirm = block_on(nlme.join(default_join_request(0xDEAD)));
        assert_eq!(confirm.status, NlmeJoinStatus::NotPermitted);
    }

    #[test]
    fn join_fails_when_already_joined() {
        let radio = MockRadio::acking();
        let (_guard, nlme) = make_nlme(radio.clone());
        nlme.nib().update_network_address(|value| *value = 0x0001);

        let confirm = block_on(nlme.join(default_join_request(0xDEAD)));
        assert_eq!(confirm.status, NlmeJoinStatus::InvalidRequest);
    }

    #[test]
    fn join_skips_capacity_rejected_parent_tries_next() {
        let radio = MockRadio::acking();
        radio.queue_association_response(
            Address::Short(PanId(0xAAAA), MacShortAddress(0x0000)),
            ExtendedAddress(0xa4c1_0000_0000_0001),
            0x0000,
            AssociationStatus::NetworkAtCapacity,
        );
        radio.queue_association_response(
            Address::Short(PanId(0xAAAA), MacShortAddress(0x0001)),
            ExtendedAddress(0xa4c1_0000_0000_0001),
            0x5678,
            AssociationStatus::Successful,
        );

        let (_guard, nlme) = make_nlme(radio.clone());

        let mut table = StorageVec::new();
        table
            .push(make_neighbor(0xAAAA, 0x0000, 0xDEAD, 200, 0))
            .unwrap();
        table
            .push(make_neighbor(0xAAAA, 0x0001, 0xDEAD, 200, 0))
            .unwrap();
        nlme.nib().update_neighbor_table(|value| *value = table);

        let confirm = block_on(nlme.join(default_join_request(0xDEAD)));
        assert_eq!(confirm.status, NlmeJoinStatus::Success);
        assert_eq!(confirm.network_address.0, 0x5678);

        let table = nlme.nib().neighbor_table();
        assert_eq!(table[0].potential_parent, 0);
        assert_eq!(table[1].relationship, 0x00);
    }

    #[test]
    fn join_all_candidates_rejected() {
        let radio = MockRadio::acking();
        radio.queue_association_response(
            Address::Short(PanId(0xAAAA), MacShortAddress(0x0000)),
            ExtendedAddress(0xa4c1_0000_0000_0001),
            0x0000,
            AssociationStatus::AccessDenied,
        );

        let (_guard, nlme) = make_nlme(radio.clone());

        let mut table = StorageVec::new();
        table
            .push(make_neighbor(0xAAAA, 0x0000, 0xDEAD, 200, 0))
            .unwrap();
        nlme.nib().update_neighbor_table(|value| *value = table);

        let confirm = block_on(nlme.join(default_join_request(0xDEAD)));
        assert_eq!(confirm.status, NlmeJoinStatus::PanAccessDenied);
        assert_eq!(confirm.network_address.0, 0xffff);
    }

    #[test]
    fn join_mac_error_reported() {
        // 7.5.6.4
        let radio = MockRadio::silent();

        let (_guard, nlme) = make_nlme(radio.clone());

        let mut table = StorageVec::new();
        table
            .push(make_neighbor(0xAAAA, 0x0000, 0xDEAD, 200, 0))
            .unwrap();
        nlme.nib().update_neighbor_table(|value| *value = table);

        let confirm = block_on(nlme.join(default_join_request(0xDEAD)));
        assert_eq!(confirm.status, NlmeJoinStatus::MacError);
    }

    #[test]
    fn join_invalid_rejoin_network() {
        let radio = MockRadio::acking();
        let (_guard, nlme) = make_nlme(radio.clone());

        let mut req = default_join_request(0xDEAD);
        req.rejoin_network = RejoinNetwork::Orphan;

        let confirm = block_on(nlme.join(req));
        assert_eq!(confirm.status, NlmeJoinStatus::InvalidRequest);
    }

    fn rejoin_request(epid: u64) -> NlmeJoinRequest {
        NlmeJoinRequest {
            extended_pan_id: IeeeAddress(epid),
            rejoin_network: RejoinNetwork::NwkRejoin,
            capability_information: CapabilityInformation(0x80),
            security_enabled: true,
            // no scan: these exercise the remembered-parent path
            scan_channels: 0..0,
            scan_duration: 0,
        }
    }

    /// Build the encrypted bytes of an inbound Rejoin Response command frame,
    /// as `poll_data` would deliver it from the parent.
    fn encrypted_rejoin_response(network_address: u16, status: u8) -> heapless::Vec<u8, 128> {
        let nib = nib::get_ref();
        let header = NwkHeader {
            frame_control: NwkFrameControl(0)
                .set_frame_type(NwkFrameType::NwkCommand)
                .set_protocol_version(2)
                .set_discover_route(DiscoverRoute::Suppress)
                .set_security_flag(true)
                .set_source_ieee_flag(true),
            destination: ShortAddress(nib.network_address()),
            source: ShortAddress(0x0000),
            radius: 1,
            sequence_number: 0,
            destination_ieee: None,
            source_ieee: Some(*nib.ieee_address()),
            multicast_control: None,
            source_route_subframe: None,
        };
        let command = Command::RejoinResponse(RejoinResponse {
            network_address: ShortAddress(network_address),
            status,
        });
        let nwk_frame = NwkFrame::NwkCommand(NwkCommandFrame { header, command });
        let mut buf = heapless::Vec::<u8, 128>::new();
        buf.resize(128, 0).unwrap();
        let len = SecurityContext::get()
            .encrypt_nwk_frame_in_place(nwk_frame, &mut buf)
            .unwrap();
        buf.truncate(len);
        buf
    }

    #[test]
    fn nwk_rejoin_not_joined_is_invalid() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());

        let confirm = block_on(nlme.join(rejoin_request(0xDEAD)));
        assert_eq!(confirm.status, NlmeJoinStatus::InvalidRequest);
    }

    #[test]
    fn nwk_rejoin_without_security_is_sent_unsecured() {
        // 4.6.3.3.2: a Trust Center rejoin carries no NWK security
        let radio = MockRadio::acking();

        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);

        let mut req = rejoin_request(0xDEAD);
        req.security_enabled = false;

        let confirm = block_on(nlme.join(req));
        assert_eq!(confirm.status, NlmeJoinStatus::MacError);
        let sent = radio
            .last_data_frame()
            .expect("the rejoin request should have gone out");
        let (header, _) = NwkHeader::try_read(&sent.payload, ()).unwrap();
        assert!(
            !header.frame_control.security_flag(),
            "4.6.3.3.2: a Trust Center rejoin carries no NWK security"
        );
    }

    #[test]
    fn nwk_rejoin_epid_mismatch_is_invalid() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());
        seed_joined_nib(&nlme);

        let confirm = block_on(nlme.join(rejoin_request(0xBEEF)));
        assert_eq!(confirm.status, NlmeJoinStatus::InvalidRequest);
    }

    #[test]
    fn nwk_wildcard_rejoin_names_the_remembered_network() {
        let radio = MockRadio::with_outcomes(&[TxOutcome {
            acked: true,
            frame_pending: true,
        }]);

        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);

        // built after seeding the nib, which holds the network key
        radio.queue_data_frame(
            Address::Short(PanId(0xAAAA), MacShortAddress(0x0000)),
            Address::Short(PanId(0xAAAA), MacShortAddress(0x1234)),
            &encrypted_rejoin_response(0x5678, 0x00),
        );

        // a wildcard rejoin resolves to the remembered network (3.6.1.4.2)
        let confirm = block_on(nlme.join(rejoin_request(0)));
        assert_eq!(confirm.status, NlmeJoinStatus::Success);
        assert_eq!(confirm.extended_pan_id.0, 0xDEAD);
        assert_eq!(*nlme.nib().extended_panid(), 0xDEAD);
        // the assigned address has to reach the hardware filter
        assert_eq!(radio.config().short_address, Some(0x5678));
        let sent = radio
            .last_data_frame()
            .expect("the rejoin request should have gone out");
        assert_eq!(
            sent.destination,
            Some(Address::Short(PanId(0xAAAA), MacShortAddress(0x0000))),
            "the request goes to the remembered parent"
        );
    }

    #[test]
    fn nwk_rejoin_success_sends_request_and_updates_address() {
        let radio = MockRadio::with_outcomes(&[TxOutcome {
            acked: true,
            frame_pending: true,
        }]);

        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);

        // built after seeding the nib, which holds the network key
        radio.queue_data_frame(
            Address::Short(PanId(0xAAAA), MacShortAddress(0x0000)),
            Address::Short(PanId(0xAAAA), MacShortAddress(0x1234)),
            &encrypted_rejoin_response(0x5678, 0x00),
        );

        let confirm = block_on(nlme.join(rejoin_request(0xDEAD)));
        assert_eq!(confirm.status, NlmeJoinStatus::Success);
        assert_eq!(confirm.network_address, ShortAddress(0x5678));
        // the remembered parent is on the channel the device stayed on
        assert_eq!(confirm.channel, 15);
        assert_eq!(nlme.nib().network_address(), 0x5678);
        // the assigned address has to reach the hardware filter
        assert_eq!(radio.config().short_address, Some(0x5678));
        let sent = radio.data_frames();
        assert_eq!(sent.len(), 1, "one rejoin request");
        assert_eq!(
            sent[0].destination,
            Some(Address::Short(PanId(0xAAAA), MacShortAddress(0x0000)))
        );
        let mut buf = [0u8; 256];
        buf[..sent[0].payload.len()].copy_from_slice(&sent[0].payload);
        let Ok(NwkFrame::NwkCommand(command_frame)) =
            SecurityContext::get().decrypt_nwk_frame_in_place(&mut buf[..sent[0].payload.len()])
        else {
            panic!("expected an encrypted NWK command frame");
        };
        let Command::RejoinRequest(request) = command_frame.command else {
            panic!("expected a rejoin request");
        };
        // allocate address set, device type clear
        assert_eq!(request.capability_information.device_type(), 0);
        assert_eq!(request.capability_information.allocate_address(), 1);
    }

    #[test]
    fn rejoin_through_a_previously_adopted_candidate_moves_to_its_channel() {
        let radio = MockRadio::with_outcomes(&[TxOutcome {
            acked: true,
            frame_pending: true,
        }]);

        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);

        // built after seeding the nib, which holds the network key
        radio.queue_data_frame(
            Address::Short(PanId(0xAAAA), MacShortAddress(0x0000)),
            Address::Short(PanId(0xAAAA), MacShortAddress(0x1234)),
            &encrypted_rejoin_response(0x5678, 0x00),
        );
        // a failed attempt adopted this parent and tuned the radio to it
        nlme.nib()
            .update_neighbor_table(|table| table[0].logical_channel = 20);

        let confirm = block_on(nlme.join(rejoin_request(0xDEAD)));

        assert_eq!(confirm.status, NlmeJoinStatus::Success);
        assert_eq!(confirm.channel, 20);
        assert_eq!(nlme.nib().channel_in_use(), 20);
    }

    #[test]
    fn a_rejoin_response_from_the_receive_path_only_signals() {
        // a concurrent receive loop may retrieve the response instead of the
        // rejoin procedure's own poll; the address it carries belongs to the
        // rejoin, which applies it only once the radio filters on it
        let (_guard, nlme) = make_nlme(MockRadio::acking());
        seed_joined_nib(&nlme);

        block_on(nlme.handle_nwk_command(
            &dummy_header(0x0000),
            Command::RejoinResponse(RejoinResponse {
                network_address: ShortAddress(0x5678),
                status: 0x00,
            }),
        ));

        assert_eq!(
            nlme.nib().network_address(),
            0x1234,
            "the seeded address stands until the rejoin confirms"
        );
        block_on(nlme.rejoin_response.wait());
    }

    #[test]
    fn nwk_rejoin_network_at_capacity() {
        let radio = MockRadio::with_outcomes(&[TxOutcome {
            acked: true,
            frame_pending: true,
        }]);

        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);

        // built after seeding the nib, which holds the network key
        radio.queue_data_frame(
            Address::Short(PanId(0xAAAA), MacShortAddress(0x0000)),
            Address::Short(PanId(0xAAAA), MacShortAddress(0x1234)),
            &encrypted_rejoin_response(0xffff, 0x01),
        );

        let confirm = block_on(nlme.join(rejoin_request(0xDEAD)));
        assert_eq!(confirm.status, NlmeJoinStatus::PanAtCapacity);
    }

    #[test]
    fn nwk_rejoin_no_response_is_mac_error() {
        let radio = MockRadio::acking();

        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);

        let confirm = block_on(nlme.join(rejoin_request(0xDEAD)));
        assert_eq!(confirm.status, NlmeJoinStatus::MacError);
    }

    #[test]
    fn nwk_rejoin_transmit_failure_is_mac_error() {
        // 7.5.6.4
        let radio = MockRadio::silent();

        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);

        let confirm = block_on(nlme.join(rejoin_request(0xDEAD)));
        assert_eq!(confirm.status, NlmeJoinStatus::MacError);
    }

    /// A minimal NWK header for feeding `handle_nwk_command` in tests; the
    /// source address is the only field most handlers inspect.
    fn dummy_header(source: u16) -> NwkHeader<'static> {
        NwkHeader {
            frame_control: NwkFrameControl(0).set_frame_type(NwkFrameType::NwkCommand),
            destination: ShortAddress(0x0000),
            source: ShortAddress(source),
            radius: 1,
            sequence_number: 0,
            destination_ieee: None,
            source_ieee: None,
            multicast_control: None,
            source_route_subframe: None,
        }
    }

    /// Seed the global NIB with a joined-network state: parent neighbor,
    /// addresses, and NWK security material.
    fn seed_joined_nib(nlme: &Nlme<SoftMac<MockRadio>, YieldDelay>) {
        use zigbee_types::ByteArray;

        use crate::nwk::nib::NetworkSecurityMaterialDescriptor;

        let nib = nlme.nib();
        nib.update_panid(|value| *value = 0xAAAA);
        nib.update_network_address(|value| *value = 0x1234);
        nib.update_extended_panid(|value| *value = 0xDEAD);
        nib.update_channel_in_use(|value| *value = 15);

        let mut table = StorageVec::new();
        let mut parent = make_neighbor(0xAAAA, 0x0000, 0xDEAD, 200, 0);
        parent.relationship = relationship::PARENT;
        // association clears the beacon fields (3.6.1.4.1.1)
        parent.logical_channel = 0;
        table.push(parent).unwrap();
        nib.update_neighbor_table(|value| *value = table);

        let mut set = StorageVec::new();
        set.push(NetworkSecurityMaterialDescriptor {
            key_seq_number: 0,
            key: ByteArray([0x42; 16]),
            network_key_type: 0,
        })
        .unwrap();
        nib.update_security_material_set(|value| *value = set);

        // a joined device's radio filters on its addresses, which is what the
        // stack's resume does on every boot
        assert!(block_on(nlme.resume()), "the seeded nib is a joined one");
    }

    #[test]
    fn a_poll_asks_for_another_while_the_parent_holds_more() {
        // IEEE 802.15.4 7.2.1.1.3
        let radio = MockRadio::acking();
        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);
        let parent = Address::Short(PanId(0xAAAA), MacShortAddress(0x0000));
        let us = Address::Short(PanId(0xAAAA), MacShortAddress(0x1234));
        radio.queue_data_frame_with_more_pending(parent, us, b"first");
        radio.queue_data_frame(parent, us, b"last");
        let mut buf = [0u8; 64];

        assert_eq!(block_on(nlme.poll_parent(&mut buf)).unwrap(), Some(5));
        assert!(
            nlme.poll_request.is_set(),
            "the receive loop polls again without waiting for its timer"
        );
        nlme.poll_request.reset();

        assert_eq!(block_on(nlme.poll_parent(&mut buf)).unwrap(), Some(4));
        assert!(!nlme.poll_request.is_set());
    }

    #[test]
    fn send_end_device_timeout_request_encodes_command() {
        let radio = MockRadio::acking();

        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);

        block_on(nlme.send_end_device_timeout_request()).unwrap();
        assert_eq!(
            nlme.pending_timeout_request.load(Ordering::Relaxed),
            nlme.nib().end_device_timeout_default()
        );

        let sent = radio.data_frames();
        assert_eq!(sent.len(), 1, "exactly one data frame");
        assert_eq!(
            sent[0].destination.unwrap(),
            Address::Short(PanId(0xAAAA), MacShortAddress(0x0000))
        );
        // header is unencrypted; verify it directly
        let (header, _) = NwkHeader::try_read(&sent[0].payload, ()).unwrap();
        assert_eq!(header.frame_control.frame_type(), NwkFrameType::NwkCommand);
        assert!(header.frame_control.security_flag());
        assert!(header.frame_control.source_ieee_flag());
        assert_eq!(header.radius, 1);
        assert_eq!(header.destination, ShortAddress(0x0000));
        assert_eq!(header.source, ShortAddress(0x1234));

        // decrypt in place to verify the command payload
        let mut buf = [0u8; 256];
        buf[..sent[0].payload.len()].copy_from_slice(&sent[0].payload);
        let frame = SecurityContext::get()
            .decrypt_nwk_frame_in_place(&mut buf[..sent[0].payload.len()])
            .unwrap();
        let NwkFrame::NwkCommand(command_frame) = frame else {
            panic!("expected NWK command frame");
        };
        let Command::EndDeviceTimeoutRequest(request) = command_frame.command else {
            panic!("expected end device timeout request");
        };
        assert_eq!(request.requested_timeout, 0x08);
        assert_eq!(request.end_device_configuration, 0x00);
    }

    #[test]
    fn send_end_device_timeout_request_not_joined() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());
        let result = block_on(nlme.send_end_device_timeout_request());
        assert!(matches!(result, Err(NetworkError::NotJoined)));
    }

    #[test]
    fn end_device_timeout_response_success_updates_nib() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());
        nlme.pending_timeout_request.store(0x03, Ordering::Relaxed);

        block_on(nlme.handle_nwk_command(
            &dummy_header(0x0000),
            Command::EndDeviceTimeoutResponse(EndDeviceTimeoutResponse {
                status: EndDeviceTimeoutResponse::STATUS_SUCCESS,
                parent_information: 0b011,
            }),
        ));

        let nib = nlme.nib();
        assert_eq!(nib.parent_information(), 0b011);
        assert_eq!(nlme.negotiated_timeout.load(Ordering::Relaxed), 0x03);
        // pending request consumed
        assert_eq!(
            nlme.pending_timeout_request.load(Ordering::Relaxed),
            NO_PENDING_TIMEOUT
        );
    }

    #[test]
    fn end_device_timeout_response_rejected_leaves_nib_untouched() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());
        nlme.pending_timeout_request.store(0x03, Ordering::Relaxed);

        block_on(nlme.handle_nwk_command(
            &dummy_header(0x0000),
            Command::EndDeviceTimeoutResponse(EndDeviceTimeoutResponse {
                status: EndDeviceTimeoutResponse::STATUS_INCORRECT_VALUE,
                parent_information: 0b001,
            }),
        ));

        let nib = nlme.nib();
        assert_eq!(nib.parent_information(), 0x00);
        assert_eq!(
            nlme.negotiated_timeout.load(Ordering::Relaxed),
            NO_PENDING_TIMEOUT
        );
    }

    #[test]
    fn end_device_timeout_response_unsolicited_ignored() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());

        block_on(nlme.handle_nwk_command(
            &dummy_header(0x0000),
            Command::EndDeviceTimeoutResponse(EndDeviceTimeoutResponse {
                status: EndDeviceTimeoutResponse::STATUS_SUCCESS,
                parent_information: 0b001,
            }),
        ));

        let nib = nlme.nib();
        assert_eq!(nib.parent_information(), 0x00);
        assert_eq!(
            nlme.negotiated_timeout.load(Ordering::Relaxed),
            NO_PENDING_TIMEOUT
        );
    }

    #[test]
    fn leave_not_joined_is_invalid() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());

        let confirm = block_on(nlme.leave(NlmeLeaveRequest {
            device_address: None,
            remove_children: false,
            rejoin: false,
        }));
        assert_eq!(confirm.status, NlmeLeaveStatus::InvalidRequest);
    }

    #[test]
    fn leave_other_device_is_unknown() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());
        seed_joined_nib(&nlme);

        let confirm = block_on(nlme.leave(NlmeLeaveRequest {
            device_address: Some(IeeeAddress(0x1111_1111_1111_1111)),
            remove_children: false,
            rejoin: false,
        }));
        assert_eq!(confirm.status, NlmeLeaveStatus::UnknownDevice);
    }

    #[test]
    fn leave_self_end_device_unicasts_to_parent_and_clears_nib() {
        let radio = MockRadio::acking();

        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);

        // 3.6.1.10.1: an end device sends the remove children sub-field as 0
        // even when the request asked for it
        let confirm = block_on(nlme.leave(NlmeLeaveRequest {
            device_address: None,
            remove_children: true,
            rejoin: false,
        }));
        assert_eq!(confirm.status, NlmeLeaveStatus::Success);
        assert_eq!(confirm.device_address, None);

        let nib = nlme.nib();
        assert_eq!(nib.network_address(), 0xffff);
        assert_eq!(*nib.extended_panid(), 0);
        assert!(nib.neighbor_table().is_empty());
        assert!(nib.security_material_set().is_empty());
        assert_eq!(nib.channel_in_use(), 0);

        // `leave` cleared the nib key
        seed_joined_nib(&nlme);
        let sent = radio.data_frames();
        assert_eq!(sent.len(), 1, "exactly one data frame");
        assert_eq!(
            sent[0].destination.unwrap(),
            Address::Short(PanId(0xAAAA), MacShortAddress(0x0000))
        );
        let mut buf = [0u8; 256];
        buf[..sent[0].payload.len()].copy_from_slice(&sent[0].payload);
        let frame = SecurityContext::get()
            .decrypt_nwk_frame_in_place(&mut buf[..sent[0].payload.len()])
            .unwrap();
        let NwkFrame::NwkCommand(command_frame) = frame else {
            panic!("expected NWK command frame");
        };
        let Command::Leave(leave) = command_frame.command else {
            panic!("expected leave command");
        };
        assert!(!leave.command_options.request());
        assert!(!leave.command_options.rejoin());
        assert!(!leave.command_options.remove_children());
    }

    #[test]
    fn leave_self_clears_nib_even_when_transmit_fails() {
        // 7.5.6.4
        let radio = MockRadio::silent();

        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);

        let confirm = block_on(nlme.leave(NlmeLeaveRequest {
            device_address: None,
            remove_children: false,
            rejoin: false,
        }));
        // 3.6.1.10.1: the local leave runs regardless of the confirm status
        assert_eq!(confirm.status, NlmeLeaveStatus::MacError);
        assert_eq!(nlme.nib().network_address(), NWK_UNASSIGNED_ADDRESS);
        assert!(nlme.nib().security_material_set().is_empty());
    }

    #[test]
    fn leave_request_to_broadcast_address_is_dropped() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());
        seed_joined_nib(&nlme);

        let header = NwkHeader {
            destination: ShortAddress(0xfffd),
            ..dummy_header(0x0000)
        };
        let leave = Leave {
            command_options: LeaveCommandOptions(0).set_request(true),
        };
        // no transmit_data expectation set: a call here would panic the mock
        block_on(nlme.handle_nwk_command(&header, Command::Leave(leave)));

        assert_eq!(nlme.nib().network_address(), 0x1234);
    }

    #[test]
    fn leave_notification_from_parent_raises_indication() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());
        seed_joined_nib(&nlme);

        let leave = Leave {
            command_options: LeaveCommandOptions(0).set_rejoin(true),
        };
        block_on(nlme.handle_nwk_command(&dummy_header(0x0000), Command::Leave(leave)));

        // 3.6.1.10.3: removed by the parent -> NULL device address
        assert_eq!(
            nlme.take_leave_indication(),
            Some(NlmeLeaveIndication {
                device_address: None,
                rejoin: true,
            })
        );
    }

    #[test]
    fn leave_self_with_rejoin_leaves_nib_untouched() {
        let radio = MockRadio::acking();

        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);

        let confirm = block_on(nlme.leave(NlmeLeaveRequest {
            device_address: None,
            remove_children: false,
            rejoin: true,
        }));
        assert_eq!(confirm.status, NlmeLeaveStatus::Success);

        let nib = nlme.nib();
        // rejoin requested: the NIB is left intact for the (not yet
        // implemented) rejoin procedure, aside from the extended PAN id
        // which 3.6.1.10.1 clears unconditionally for an end device
        assert_eq!(nib.network_address(), 0x1234);
        assert_eq!(*nib.extended_panid(), 0);
        assert!(!nib.neighbor_table().is_empty());
    }

    #[test]
    fn leave_notification_removes_only_the_notifying_neighbor() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());
        seed_joined_nib(&nlme);
        nlme.nib().update_neighbor_table(|table| {
            let _ = table.push(make_neighbor(0xAAAA, 0x5678, 0xBEEF, 200, 1));
        });
        assert_eq!(nlme.nib().neighbor_table().len(), 2);

        let leave = Leave {
            command_options: LeaveCommandOptions(0),
        };
        block_on(nlme.handle_nwk_command(&dummy_header(0x5678), Command::Leave(leave)));

        let nib = nlme.nib();
        assert_eq!(nib.neighbor_table().len(), 1);
        assert_eq!(
            nib.neighbor_table()[0].network_address,
            ShortAddress(0x0000)
        );
        // not our parent -> we are still joined
        assert_ne!(nib.network_address(), 0xffff);
    }

    #[test]
    fn leave_notification_from_parent_marks_device_removed() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());
        seed_joined_nib(&nlme);

        let leave = Leave {
            command_options: LeaveCommandOptions(0),
        };
        block_on(nlme.handle_nwk_command(&dummy_header(0x0000), Command::Leave(leave)));

        let nib = nlme.nib();
        assert_eq!(*nib.extended_panid(), 0);
        assert!(nib.neighbor_table().is_empty());
    }

    #[test]
    fn leave_request_from_parent_triggers_self_removal() {
        let radio = MockRadio::acking();

        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);

        let leave = Leave {
            command_options: LeaveCommandOptions(0).set_request(true),
        };
        block_on(nlme.handle_nwk_command(&dummy_header(0x0000), Command::Leave(leave)));

        assert_eq!(nlme.nib().network_address(), 0xffff);
    }

    #[test]
    fn leave_request_from_non_parent_is_ignored() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());
        seed_joined_nib(&nlme);

        let leave = Leave {
            command_options: LeaveCommandOptions(0).set_request(true),
        };
        // no transmit_data expectation set: a call here would panic the mock
        block_on(nlme.handle_nwk_command(&dummy_header(0x9999), Command::Leave(leave)));

        assert_eq!(nlme.nib().network_address(), 0x1234);
    }

    #[test]
    fn leave_request_dropped_for_coordinator() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());
        seed_joined_nib(&nlme);
        nlme.nib().update_network_address(|value| *value = 0x0000);

        let leave = Leave {
            command_options: LeaveCommandOptions(0).set_request(true),
        };
        // no transmit_data expectation set: a call here would panic the mock
        block_on(nlme.handle_nwk_command(&dummy_header(0x0000), Command::Leave(leave)));

        assert_eq!(nlme.nib().network_address(), 0x0000);
    }

    #[test]
    fn negotiated_poll_interval() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());
        let nib = nlme.nib();

        // not negotiated: keepalives follow nwkEndDeviceTimeoutDefault (256 min)
        assert_eq!(nlme.negotiated_poll_interval_ms(), None);
        assert_eq!(nlme.keepalive_interval_ms(), Some(15_360_000 / 3));

        // negotiated 2 min with MAC data poll keepalive: 120 s / 3 = 40 s
        nlme.negotiated_timeout.store(1, Ordering::Relaxed);
        nib.update_parent_information(|value| {
            *value = EndDeviceTimeoutResponse::MAC_DATA_POLL_KEEPALIVE;
        });
        assert_eq!(nlme.negotiated_poll_interval_ms(), Some(40_000));

        // parent without MAC data poll keepalive support
        nib.update_parent_information(|value| {
            *value = EndDeviceTimeoutResponse::TIMEOUT_REQUEST_KEEPALIVE;
        });
        assert_eq!(nlme.negotiated_poll_interval_ms(), None);
    }

    #[test]
    fn keepalive_method_follows_parent_information() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());
        let nib = nlme.nib();

        // no negotiated timeout
        assert_eq!(nlme.keepalive_method(), KeepaliveMethod::None);

        nlme.negotiated_timeout.store(1, Ordering::Relaxed);
        nib.update_parent_information(|value| {
            *value = EndDeviceTimeoutResponse::TIMEOUT_REQUEST_KEEPALIVE;
        });
        assert_eq!(nlme.keepalive_method(), KeepaliveMethod::TimeoutRequest);

        // bit 0 takes precedence over bit 1
        nib.update_parent_information(|value| {
            *value = EndDeviceTimeoutResponse::MAC_DATA_POLL_KEEPALIVE
                | EndDeviceTimeoutResponse::TIMEOUT_REQUEST_KEEPALIVE;
        });
        assert_eq!(nlme.keepalive_method(), KeepaliveMethod::MacDataPoll);
    }

    #[test]
    fn local_timeout_expiry_raises_parent_link_failure() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());
        seed_joined_nib(&nlme);
        let nib = nlme.nib();

        // no negotiated timeout: nothing to track
        assert!(!nlme.tick_parent_timeout(10_000));
        assert!(nlme.take_nwk_status_indication().is_none());

        // 10 s timeout, refreshed by the negotiation
        nlme.negotiated_timeout.store(0, Ordering::Relaxed);
        nib.update_parent_information(|value| {
            *value = EndDeviceTimeoutResponse::MAC_DATA_POLL_KEEPALIVE;
        });
        nlme.refresh_parent_timeout();

        assert!(!nlme.tick_parent_timeout(4_000));
        assert!(!nlme.tick_parent_timeout(4_000));
        assert!(nlme.tick_parent_timeout(4_000));

        let indication = nlme
            .take_nwk_status_indication()
            .expect("indication raised");
        assert_eq!(indication.status, NetworkStatusCode::ParentLinkFailure);
        assert_eq!(indication.network_address, ShortAddress(0x0000));

        // expiry stops the tracking: it fires once, until the next keepalive
        assert!(!nlme.tick_parent_timeout(4_000));
        assert!(nlme.take_nwk_status_indication().is_none());
    }

    #[test]
    fn keepalive_without_response_raises_parent_link_failure() {
        let radio = MockRadio::acking();

        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);
        let nib = nlme.nib();
        nlme.negotiated_timeout.store(1, Ordering::Relaxed);
        nib.update_parent_information(|value| {
            *value = EndDeviceTimeoutResponse::TIMEOUT_REQUEST_KEEPALIVE;
        });

        let result = block_on(nlme.send_timeout_request_keepalive());
        assert!(matches!(result, Err(NetworkError::ParentLinkFailure)));
        assert!(nlme.poll_request.is_set());
        assert_eq!(
            nlme.take_nwk_status_indication().map(|i| i.status),
            Some(NetworkStatusCode::ParentLinkFailure)
        );
    }

    #[test]
    fn poll_parent_until_data_keeps_polling_past_no_ack() {
        let radio = MockRadio::silent();

        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);

        let mut buf = [0u8; 128];
        let result = block_on(nlme.poll_parent_until_data(&mut buf, 3));
        assert!(matches!(
            result,
            Err(NetworkError::MacError(MacError::NoData))
        ));
        assert_eq!(
            radio.transmissions().len(),
            3 * (usize::from(A_MAX_FRAME_RETRIES) + 1),
            "all three polls went out, each exhausting its frame retries"
        );
    }

    #[test]
    fn keepalive_response_refreshes_local_timeout() {
        let radio = MockRadio::acking();

        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);
        let nib = nlme.nib();
        // request and negotiate the 120 s timeout enumeration
        nib.update_end_device_timeout_default(|value| *value = 1);
        nlme.negotiated_timeout.store(1, Ordering::Relaxed);
        nib.update_parent_information(|value| {
            *value = EndDeviceTimeoutResponse::TIMEOUT_REQUEST_KEEPALIVE;
        });

        // stands in for the receive path delivering the parent's response
        let deliver = async {
            let mut frame = encrypted_timeout_response(EndDeviceTimeoutResponse::STATUS_SUCCESS);
            let _ = nlme.process_received_nwk_frame(&mut frame).await;
            core::future::pending::<()>().await;
        };
        let result = block_on(async {
            select! {
                result = nlme.send_timeout_request_keepalive() => result,
                () = deliver => Err(NetworkError::ParentLinkFailure),
            }
        });
        assert!(result.is_ok());
        assert!(nlme.take_nwk_status_indication().is_none());
        // the negotiated 120 s are being tracked again
        assert!(!nlme.tick_parent_timeout(119_000));
        assert!(nlme.tick_parent_timeout(1_000));
    }

    #[test]
    fn repeated_transmit_failures_report_parent_link_failure() {
        // 7.5.6.4
        let radio = MockRadio::silent();

        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);

        // 3.6.3.7: a single failure does not condemn the link
        for _ in 1..MAX_PARENT_TRANSMIT_FAILURES {
            assert!(matches!(
                block_on(nlme.send_data(ShortAddress(0x0000), true, &[1, 2, 3])),
                Err(NetworkError::MacError(_))
            ));
            assert!(nlme.take_nwk_status_indication().is_none());
        }

        // 3.6.3.7.1: the failed link to the parent is reported as 0x09
        assert!(matches!(
            block_on(nlme.send_data(ShortAddress(0x0000), true, &[1, 2, 3])),
            Err(NetworkError::ParentLinkFailure)
        ));
        assert_eq!(
            nlme.take_nwk_status_indication().map(|i| i.status),
            Some(NetworkStatusCode::ParentLinkFailure)
        );
        // the counter restarts, so the next failure is not reported at once
        assert!(matches!(
            block_on(nlme.send_data(ShortAddress(0x0000), true, &[1, 2, 3])),
            Err(NetworkError::MacError(_))
        ));
    }

    #[test]
    fn successful_transmission_clears_the_failure_counter() {
        // one failed nwk transmission is aMaxFrameRetries + 1 attempts (7.5.6.4)
        let mut outcomes = std::vec![
            TxOutcome {
                acked: false,
                frame_pending: false,
            };
            usize::from(A_MAX_FRAME_RETRIES) + 1
        ];
        outcomes.push(TxOutcome {
            acked: true,
            frame_pending: true,
        });
        let radio = MockRadio::with_outcomes(&outcomes);

        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);

        let _ = block_on(nlme.send_data(ShortAddress(0x0000), true, &[1, 2, 3]));
        assert_eq!(nlme.transmit_failures(ShortAddress(0x0000)), 1);

        assert!(block_on(nlme.send_data(ShortAddress(0x0000), true, &[1, 2, 3])).is_ok());
        assert_eq!(nlme.transmit_failures(ShortAddress(0x0000)), 0);
    }

    #[test]
    fn select_rejoin_candidates_ignores_permit_joining() {
        let (_guard, nlme) = make_nlme(MockRadio::acking());
        let mut closed = make_neighbor(0xAAAA, 0x1234, 0xDEAD, 200, 1);
        closed.permit_joining = false;
        nlme.nib().update_neighbor_table(|table| {
            let _ = table.push(closed);
        });

        // a closed network still accepts a device it already knows (3.6.1.4.2)
        assert!(
            nlme.select_parent_candidates(IeeeAddress(0xDEAD), false)
                .is_empty()
        );
        assert_eq!(
            nlme.select_rejoin_candidates(IeeeAddress(0xDEAD), false),
            heapless::Vec::<usize, 16>::from_slice(&[0]).unwrap()
        );
    }

    #[test]
    fn discovery_keeps_strongest_neighbors_when_full() {
        // The ESP MAC can return more scan results than the fixed NIB holds.
        let neighbors = collect_discovery_neighbors::<16>(
            (0_u8..17).map(|i| make_neighbor(0xAAAA, u16::from(i), 0xDEAD, i + 100, 1)),
        );

        assert_eq!(neighbors.len(), 16);
        assert!(
            !neighbors
                .iter()
                .any(|n| n.network_address == ShortAddress(0))
        );
        assert!(
            neighbors
                .iter()
                .any(|n| n.network_address == ShortAddress(16))
        );
    }

    #[test]
    fn discovery_coalesces_repeated_beacons() {
        let neighbors = collect_discovery_neighbors::<16>(
            (0_u8..27).map(|i| make_neighbor(0xAAAA, 0x1234, 0xDEAD, i + 100, 1)),
        );

        assert_eq!(neighbors.len(), 1);
        assert_eq!(neighbors[0].lqi, 126);
    }

    #[test]
    fn discovery_does_not_replace_stronger_neighbors() {
        let neighbors = collect_discovery_neighbors::<16>(
            (0_u8..17).map(|i| make_neighbor(0xAAAA, u16::from(i), 0xDEAD, 200 - i, 1)),
        );

        assert_eq!(neighbors.len(), 16);
        assert!(
            neighbors
                .iter()
                .any(|n| n.network_address == ShortAddress(0))
        );
        assert!(
            !neighbors
                .iter()
                .any(|n| n.network_address == ShortAddress(16))
        );
    }

    #[test]
    fn discovery_distinguishes_devices_networks_and_channels() {
        let neighbors = collect_discovery_neighbors::<16>((0..5).map(|i| {
            let mut neighbor = make_neighbor(0xAAAA, 0x1234, 0xDEAD, 200, 1);
            match i {
                1 => neighbor.network_address = ShortAddress(0x5678),
                2 => neighbor.pan_id = 0xBBBB,
                3 => neighbor.extended_pan_id = IeeeAddress(0xBEEF),
                4 => neighbor.logical_channel = 12,
                _ => (),
            }
            neighbor
        }));

        assert_eq!(neighbors.len(), 5);
    }

    #[test]
    fn discovery_refreshes_duplicate_beacon_fields() {
        let neighbors = collect_discovery_neighbors::<1>((0..2).map(|i| {
            let mut neighbor = make_neighbor(0xAAAA, 0x1234, 0xDEAD, 200, 1);
            if i == 1 {
                neighbor.lqi = 100;
                neighbor.permit_joining = false;
                neighbor.update_id = 1;
            }
            neighbor
        }));

        assert_eq!(neighbors.len(), 1);
        assert_eq!(neighbors[0].lqi, 200);
        assert!(!neighbors[0].permit_joining);
        assert_eq!(neighbors[0].update_id, 1);
    }

    #[test]
    fn rejoin_scans_when_the_known_parent_is_gone() {
        // 7.5.6.4
        let radio = MockRadio::silent();
        // the remembered parent no longer answers, so a scan follows

        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);

        let mut request = rejoin_request(0xDEAD);
        request.scan_channels = 20..21;
        let confirm = block_on(nlme.join(request));

        // the scan found no beacon of the remembered network
        assert_eq!(confirm.status, NlmeJoinStatus::NotPermitted);
        assert_eq!(
            radio.beacon_requests(),
            1,
            "the one requested channel was scanned"
        );
        assert!(
            radio.configs().iter().any(|config| config.channel == 20),
            "nothing but the scan tunes the radio away from the nib's channel"
        );
    }

    #[test]
    fn resume_tunes_to_the_persisted_channel() {
        let radio = MockRadio::acking();

        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);

        assert!(block_on(nlme.resume()));
        assert_eq!(radio.config().channel, 15, "the persisted channel");
        assert_eq!(radio.config().pan_id, Some(0xAAAA));
        assert_eq!(radio.config().short_address, Some(0x1234));
        assert!(
            !radio.config().rx_on_when_idle,
            "an end device does not idle with rx on"
        );
    }

    #[test]
    fn resume_without_a_persisted_channel_keeps_the_radio_channel() {
        let radio = MockRadio::acking();

        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);
        nlme.nib().update_channel_in_use(|value| *value = 0);
        let channel = radio.config().channel;

        assert!(block_on(nlme.resume()));
        assert_eq!(
            radio.config().channel,
            channel,
            "the radio channel must be left alone"
        );
        assert!(
            radio.config().short_address.is_some(),
            "the address is still applied"
        );
    }

    #[test]
    fn resume_off_a_network_leaves_the_radio_alone() {
        let radio = MockRadio::acking();

        let (_guard, nlme) = make_nlme(radio.clone());

        assert!(!block_on(nlme.resume()));
        assert_eq!(radio.config(), RadioConfig::default());
    }

    #[test]
    fn adopt_parent_follows_the_candidate_channel_and_pan() {
        let radio = MockRadio::acking();

        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);
        // the network changed its pan id as well as its channel (3.6.1.4.2)
        let mut candidate = make_neighbor(0xBBBB, 0x1234, 0xDEAD, 200, 1);
        candidate.logical_channel = 20;
        candidate.update_id = 7;
        nlme.nib().update_neighbor_table(|table| {
            let _ = table.push(candidate);
        });

        let adopted = block_on(nlme.adopt_parent(1));

        assert_eq!(adopted, Some((ShortAddress(0x1234), 20)));
        assert_eq!(nlme.parent_short_address().unwrap(), ShortAddress(0x1234));
        assert_eq!(nlme.nib().update_id(), 7);
        // persisted only once the candidate accepts the rejoin
        assert_eq!(nlme.nib().channel_in_use(), 15);
        // the previous parent is demoted: only one entry is the parent
        let table = nlme.nib().neighbor_table();
        assert_eq!(
            table
                .iter()
                .filter(|n| n.relationship == relationship::PARENT)
                .count(),
            1
        );
        assert_eq!(radio.config().channel, 20, "the candidate's channel");
        assert_eq!(nlme.nib().panid(), 0xBBBB);
        assert_eq!(
            radio.config().pan_id,
            Some(0xBBBB),
            "the filter follows the pan id, not only the channel"
        );
    }

    #[test]
    fn rejoin_without_scan_channels_keeps_the_remembered_parent_failure() {
        // 7.5.6.4
        let radio = MockRadio::silent();

        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);

        let confirm = block_on(nlme.join(rejoin_request(0xDEAD)));
        assert_eq!(confirm.status, NlmeJoinStatus::MacError);
        assert_eq!(
            radio.beacon_requests(),
            0,
            "a rejoin without scan channels must not scan"
        );
    }

    #[test]
    fn rejoin_without_scan_channels_retries_the_discovered_routers() {
        // one failed nwk transmission is aMaxFrameRetries + 1 attempts (7.5.6.4)
        let mut outcomes = std::vec![
            TxOutcome {
                acked: false,
                frame_pending: false,
            };
            usize::from(A_MAX_FRAME_RETRIES) + 1
        ];
        outcomes.push(TxOutcome {
            acked: true,
            frame_pending: true,
        });
        let radio = MockRadio::with_outcomes(&outcomes);

        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);

        // built after seeding the nib, which holds the network key
        radio.queue_data_frame(
            Address::Short(PanId(0xAAAA), MacShortAddress(0x0000)),
            Address::Short(PanId(0xAAAA), MacShortAddress(0x1234)),
            &encrypted_rejoin_response(0x5678, 0x00),
        );
        let mut router = make_neighbor(0xAAAA, 0x2222, 0xDEAD, 200, 1);
        router.logical_channel = 20;
        nlme.nib().update_neighbor_table(|table| {
            let _ = table.push(router);
        });

        let confirm = block_on(nlme.join(rejoin_request(0xDEAD)));

        assert_eq!(confirm.status, NlmeJoinStatus::Success);
        assert_eq!(confirm.channel, 20);
        assert_eq!(nlme.parent_short_address().unwrap(), ShortAddress(0x2222));
        assert_eq!(
            radio.beacon_requests(),
            0,
            "the discovered router is retried without a scan"
        );
        // beacon data of the discovery is not retained after the rejoin
        let table = nlme.nib().neighbor_table();
        assert!(table.iter().all(|n| n.extended_pan_id == IeeeAddress(0)));
    }

    #[test]
    fn leave_request_from_parent_raises_indication_with_rejoin_flag() {
        let radio = MockRadio::acking();

        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);

        let leave = Leave {
            command_options: LeaveCommandOptions(0).set_request(true).set_rejoin(true),
        };
        block_on(nlme.handle_nwk_command(&dummy_header(0x0000), Command::Leave(leave)));

        // 3.2.2.19: removed by the parent -> NULL device address; the higher
        // layer drives the rejoin (3.6.1.10.4 step 1)
        assert_eq!(
            nlme.take_leave_indication(),
            Some(NlmeLeaveIndication {
                device_address: None,
                rejoin: true,
            })
        );
    }

    #[test]
    fn rejoin_after_leave_accepts_the_requested_extended_pan_id() {
        let radio = MockRadio::with_outcomes(&[TxOutcome {
            acked: true,
            frame_pending: true,
        }]);

        let (_guard, nlme) = make_nlme(radio.clone());
        seed_joined_nib(&nlme);
        // a leave zeroed the extended PAN id (3.6.1.10.1)
        nlme.nib().update_extended_panid(|value| *value = 0);
        radio.queue_data_frame(
            Address::Short(PanId(0xAAAA), MacShortAddress(0x0000)),
            Address::Short(PanId(0xAAAA), MacShortAddress(0x1234)),
            &encrypted_rejoin_response(0x5678, 0x00),
        );

        let confirm = block_on(nlme.join(rejoin_request(0xDEAD)));

        assert_eq!(confirm.status, NlmeJoinStatus::Success);
        assert_eq!(*nlme.nib().extended_panid(), 0xDEAD);
    }

    // yields once, so a concurrent future gets to run during every wait
    #[derive(Clone)]
    struct YieldDelay;

    impl DelayNs for YieldDelay {
        async fn delay_ns(&mut self, _ns: u32) {
            zigbee_types::sync::yield_now().await;
        }
    }

    /// An encrypted End Device Timeout Response as the parent sends it.
    fn encrypted_timeout_response(status: u8) -> heapless::Vec<u8, 128> {
        let nib = nib::get_ref();
        let header = NwkHeader {
            frame_control: NwkFrameControl(0)
                .set_frame_type(NwkFrameType::NwkCommand)
                .set_protocol_version(2)
                .set_discover_route(DiscoverRoute::Suppress)
                .set_security_flag(true)
                .set_source_ieee_flag(true),
            destination: ShortAddress(nib.network_address()),
            source: ShortAddress(0x0000),
            radius: 1,
            sequence_number: 0,
            destination_ieee: None,
            source_ieee: Some(*nib.ieee_address()),
            multicast_control: None,
            source_route_subframe: None,
        };
        let command = Command::EndDeviceTimeoutResponse(EndDeviceTimeoutResponse {
            status,
            parent_information: EndDeviceTimeoutResponse::TIMEOUT_REQUEST_KEEPALIVE,
        });
        let nwk_frame = NwkFrame::NwkCommand(NwkCommandFrame { header, command });
        let mut buf = heapless::Vec::<u8, 128>::new();
        buf.resize(128, 0).unwrap();
        let len = SecurityContext::get()
            .encrypt_nwk_frame_in_place(nwk_frame, &mut buf)
            .unwrap();
        buf.truncate(len);
        buf
    }
}
