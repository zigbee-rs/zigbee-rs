//! NLME service primitives (3.2.2)
//!
//! Request, confirm, and indication types for all NLME-SAP primitives.
#[cfg(feature = "alloc")]
use alloc::vec::Vec;

use zigbee_mac::BeaconOrder;
use zigbee_mac::SuperframeOrder;
use zigbee_mac::mlme::PanDescriptor;
use zigbee_types::IeeeAddress;
use zigbee_types::ShortAddress;

use crate::nwk::frame::command::network_status::NetworkStatusCode;
use crate::nwk::nib::CapabilityInformation;

/// 3.2.2.4 - NLME-NETWORK-DISCOVERY.confirm
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct NlmeNetworkDiscoveryConfirm {
    #[cfg(feature = "alloc")]
    pub network_descriptor: Vec<NetworkDescriptor>,
    #[cfg(not(feature = "alloc"))]
    pub network_descriptor:
        heapless::Vec<NetworkDescriptor, { zigbee_mac::mlme::MAX_IEEE802154_CHANNELS }>,
}

impl NlmeNetworkDiscoveryConfirm {
    pub(super) fn from_descriptors(descriptors: impl Iterator<Item = NetworkDescriptor>) -> Self {
        // The MAC may return a growable scan list even when this layer uses
        // fixed-capacity storage.
        #[cfg(not(feature = "alloc"))]
        let descriptors = descriptors.take(zigbee_mac::mlme::MAX_IEEE802154_CHANNELS);

        Self {
            network_descriptor: descriptors.collect(),
        }
    }
}

/// Network descriptor
///
/// Each entry corresponds to a single beacon received during network
/// discovery.  See Table 3-12 for the fields returned to the next
/// higher layer.
#[derive(Debug, Clone)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct NetworkDescriptor {
    /// 64-bit PAN identifier
    pub extended_pan_id: IeeeAddress,
    /// 16-bit PAN identifier
    pub pan_id: ShortAddress,
    /// update ID from the NIB
    pub update_id: u8,
    /// current logical channel
    pub logical_channel: u8,
    /// A zigbee stack profile
    pub stack_profile: u8,
    /// version of the Zigbee protocol in use
    pub zigbee_version: u8,
    /// specifies how often the MAC sub-layer beacon is to be transmitted
    // re-exported from `ieee802154`, which implements no `defmt::Format`, so
    // both orders ride along via `Debug`
    #[cfg_attr(feature = "defmt", defmt(Debug2Format))]
    pub beacon_order: BeaconOrder,
    /// for beacon oriented networks
    #[cfg_attr(feature = "defmt", defmt(Debug2Format))]
    pub superframe_order: SuperframeOrder,
    /// indicates that at least one Zigbee router or network currently permits
    /// joining
    pub permit_joining: bool,
    /// set to TRUE if the device is capable of accepting join requests from
    /// router-capable devices
    pub router_capacity: bool,
    /// set to TRUE if the device is capable of accepting join requests from end
    /// devices
    pub end_device_capacity: bool,
}

impl From<PanDescriptor> for NetworkDescriptor {
    fn from(pd: PanDescriptor) -> Self {
        Self {
            extended_pan_id: pd.zigbee_beacon.extended_pan_id,
            pan_id: pd.coord_pan_id,
            update_id: pd.zigbee_beacon.update_id,
            logical_channel: pd.channel,
            stack_profile: pd.zigbee_beacon.stack_profile.stack_profile(),
            zigbee_version: pd.zigbee_beacon.stack_profile.protocol_version(),
            beacon_order: pd.superframe_spec.beacon_order,
            superframe_order: pd.superframe_spec.superframe_order,
            permit_joining: pd.superframe_spec.association_permit,
            router_capacity: pd.zigbee_beacon.stack_profile.router_capacity(),
            end_device_capacity: pd.zigbee_beacon.stack_profile.end_device_capacity(),
        }
    }
}

/// 3.2.2.5 - NLME-NETWORK-FORMATION.request
pub struct NlmeNetworkFormationRequest {}
/// 3.2.2.6 - NLME-NETWORK-FORMATION.confirm
pub struct NlmeNetworkFormationConfirm {}

/// 3.2.2.7 - NLME-PERMIT-JOINING.request
pub struct NlmePermitJoiningRequest {
    pub permit_duration: u8,
}
/// 3.2.2.8 - NLME-PERMIT-JOINING.confirm
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct NlmePermitJoiningConfirm {
    pub status: NlmeJoinStatus,
}
/// 3.2.2.9 - NLME-START-ROUTER.request
pub struct NlmeStartRouterRequest {}
/// 3.2.2.10 - NLME-START-ROUTER.confirm
pub struct NlmeStartRouterConfirm {}
/// 3.2.2.11 - NLME-ED-SCAN.request
pub struct NlmeEdScanRequest {}
/// 3.2.2.12 - NLME-ED-SCAN.confirm
pub struct NlmeEdScanConfirm {}
/// Method used to join or rejoin a network (Table 3-21).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum RejoinNetwork {
    /// Join through MAC association (0x00).
    Association,
    /// Join or rejoin using the orphaning procedure (0x01).
    Orphan,
    /// Rejoin using the NWK rejoin procedure (0x02).
    NwkRejoin,
    /// Change the operational channel (0x03).
    ChannelChange,
}

/// 3.2.2.13 - NLME-JOIN.request
///
/// See Table 3-21 for the full list of parameters.
pub struct NlmeJoinRequest {
    pub extended_pan_id: IeeeAddress,
    pub rejoin_network: RejoinNetwork,
    /// Capability information bitmap (Table 3-62).
    pub capability_information: CapabilityInformation,
    pub security_enabled: bool,
    /// Channels scanned for a parent when the remembered one does not answer
    /// a rejoin (ScanChannels). An empty range restricts a rejoin to the
    /// remembered parent; an association join ignores it and uses the
    /// neighbor table filled by network discovery.
    pub scan_channels: core::ops::Range<u8>,
    /// Scan duration of that rejoin scan (ScanDuration).
    pub scan_duration: u8,
}
/// 3.2.2.14 - NLME-JOIN.indication
pub struct NlmeJoinIndication {
    pub(crate) network_address: u16,
    pub(crate) extended_address: u64,
    pub(crate) capability_information: u8,
    pub(crate) rejoin_network: RejoinNetwork,
    pub(crate) secure_rejoin: bool,
}
/// 3.2.2.15 - NLME-JOIN.confirm
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct NlmeJoinConfirm {
    pub status: NlmeJoinStatus,
    pub network_address: ShortAddress,
    pub extended_pan_id: IeeeAddress,
    /// Logical channel of the joined network (from ChannelListStructure,
    /// Table 3-25).
    pub channel: u8,
    pub enhanced_beacon_type: bool,
    pub mac_interface_index: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum NlmeJoinStatus {
    /// Join completed successfully.
    Success,
    /// The request was invalid (e.g. device already joined, unsupported rejoin
    /// method).
    InvalidRequest,
    /// No suitable parent was found in the neighbor table.
    NotPermitted,
    /// Network discovery found no matching networks.
    NoNetworks,
    /// MAC sub-layer reported PAN at capacity.
    PanAtCapacity,
    /// MAC sub-layer reported PAN access denied.
    PanAccessDenied,
    /// The MAC sub-layer failed: the association was refused
    /// (MLME-ASSOCIATE.confirm) or the radio could not be programmed.
    MacError,
    // TODO: add more from 3.2.2.13.3
}

/// 3.2.2.16 - NLME-DIRECT-JOIN.request
pub struct NlmeDirectJoinRequest {}
/// 3.2.2.17 - NLME-DIRECT-JOIN.confirm
pub struct NlmeDirectJoinConfirm {}

/// 3.2.2.18 - NLME-LEAVE.request (Table 3-26).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct NlmeLeaveRequest {
    /// IEEE address of the device to remove, or `None` for this device to
    /// remove itself.
    pub device_address: Option<IeeeAddress>,
    /// Also ask the leaving device to remove its own children.
    pub remove_children: bool,
    /// Ask the leaving device to rejoin the network afterwards.
    pub rejoin: bool,
}
/// 3.2.2.19 - NLME-LEAVE.indication (Table 3-27).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct NlmeLeaveIndication {
    /// IEEE address of the device that left, or `None` if this device was
    /// removed by its parent.
    pub device_address: Option<IeeeAddress>,
    pub rejoin: bool,
}
/// 3.2.2.20 - NLME-LEAVE.confirm (Table 3-28).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct NlmeLeaveConfirm {
    pub status: NlmeLeaveStatus,
    /// Echoes the request's `device_address`, or `None` for a self-leave.
    pub device_address: Option<IeeeAddress>,
}

/// Status codes for NLME-LEAVE.confirm and Mgmt_Leave_rsp (Table 3-28).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum NlmeLeaveStatus {
    Success,
    /// Not currently joined, or the request is otherwise malformed.
    InvalidRequest,
    /// `device_address` does not name a known end-device child.
    UnknownDevice,
    /// The MAC sub-layer failed to transmit the leave command frame.
    MacError,
    /// The requester is not allowed to remove this device (3.6.1.10.3.1).
    NotAuthorized,
}

/// 3.2.2.32 - NLME-NWK-STATUS.indication (Table 3-37).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct NlmeNwkStatusIndication {
    /// The error code associated with the failure.
    pub status: NetworkStatusCode,
    /// Network address of the device the status information belongs to.
    pub network_address: ShortAddress,
}

/// 3.2.2.21 - NLME-RESET.request
pub struct NlmeResetRequest {}
/// 3.2.2.22 - NLME-RESET.confirm
pub struct NlmeResetConfirm {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_confirm_handles_more_descriptors_than_fixed_capacity() {
        let confirm =
            NlmeNetworkDiscoveryConfirm::from_descriptors((0..28).map(|i| NetworkDescriptor {
                extended_pan_id: IeeeAddress(i),
                pan_id: ShortAddress(0xAAAA),
                update_id: 0,
                logical_channel: 11,
                stack_profile: 2,
                zigbee_version: 2,
                beacon_order: BeaconOrder::OnDemand,
                superframe_order: SuperframeOrder::Inactive,
                permit_joining: true,
                router_capacity: true,
                end_device_capacity: true,
            }));

        #[cfg(not(feature = "alloc"))]
        assert_eq!(confirm.network_descriptor.len(), 27);
        #[cfg(feature = "alloc")]
        assert_eq!(confirm.network_descriptor.len(), 28);
        assert_eq!(
            confirm.network_descriptor[0].extended_pan_id,
            IeeeAddress(0)
        );
        assert_eq!(
            confirm.network_descriptor[26].extended_pan_id,
            IeeeAddress(26)
        );
    }
}
