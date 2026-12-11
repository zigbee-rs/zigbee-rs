//! Zigbee Device Profile (2.4)
//!
//! Frame formats of the commands ZDOs exchange on endpoint 0: device and
//! service discovery, binding and network management.
//!
//! Every ZDP frame starts with a transaction sequence number (2.4.2.8),
//! followed by the command payload modelled by the types of this module.

pub mod binding;
pub mod discovery;
pub mod management;

use zigbee_macros::impl_byte;

/// Zigbee Device Profile identifier.
pub const PROFILE_ID: u16 = 0x0000;
/// Endpoint of the ZDO.
pub const ENDPOINT: u8 = 0x00;

/// A response's cluster identifier is its request's with this bit set
/// (2.4.4).
pub const RESPONSE_CLUSTER_FLAG: u16 = 0x8000;

/// NWK_addr_req (2.4.3.1.1).
pub const NWK_ADDR_REQ: u16 = 0x0000;
/// IEEE_addr_req (2.4.3.1.2).
pub const IEEE_ADDR_REQ: u16 = 0x0001;
/// Node_Desc_req (2.4.3.1.3).
pub const NODE_DESC_REQ: u16 = 0x0002;
/// Power_Desc_req (2.4.3.1.4).
pub const POWER_DESC_REQ: u16 = 0x0003;
/// Simple_Desc_req (2.4.3.1.5).
pub const SIMPLE_DESC_REQ: u16 = 0x0004;
/// Active_EP_req (2.4.3.1.6).
pub const ACTIVE_EP_REQ: u16 = 0x0005;
/// Match_Desc_req (2.4.3.1.7).
pub const MATCH_DESC_REQ: u16 = 0x0006;
/// Device_annce (2.4.3.1.11).
pub const DEVICE_ANNCE: u16 = 0x0013;
/// Bind_req (2.4.3.2.2).
pub const BIND_REQ: u16 = 0x0021;
/// Unbind_req (2.4.3.2.3).
pub const UNBIND_REQ: u16 = 0x0022;
/// Mgmt_Leave_req (2.4.3.3.5).
pub const MGMT_LEAVE_REQ: u16 = 0x0034;

/// NWK_addr_rsp (2.4.4.2.1).
pub const NWK_ADDR_RSP: u16 = NWK_ADDR_REQ | RESPONSE_CLUSTER_FLAG;
/// IEEE_addr_rsp (2.4.4.2.2).
pub const IEEE_ADDR_RSP: u16 = IEEE_ADDR_REQ | RESPONSE_CLUSTER_FLAG;
/// Node_Desc_rsp (2.4.4.2.3).
pub const NODE_DESC_RSP: u16 = NODE_DESC_REQ | RESPONSE_CLUSTER_FLAG;
/// Power_Desc_rsp (2.4.4.2.4).
pub const POWER_DESC_RSP: u16 = POWER_DESC_REQ | RESPONSE_CLUSTER_FLAG;
/// Simple_Desc_rsp (2.4.4.2.5).
pub const SIMPLE_DESC_RSP: u16 = SIMPLE_DESC_REQ | RESPONSE_CLUSTER_FLAG;
/// Active_EP_rsp (2.4.4.2.6).
pub const ACTIVE_EP_RSP: u16 = ACTIVE_EP_REQ | RESPONSE_CLUSTER_FLAG;
/// Match_Desc_rsp (2.4.4.2.7).
pub const MATCH_DESC_RSP: u16 = MATCH_DESC_REQ | RESPONSE_CLUSTER_FLAG;
/// Bind_rsp (2.4.4.3.2).
pub const BIND_RSP: u16 = BIND_REQ | RESPONSE_CLUSTER_FLAG;
/// Unbind_rsp (2.4.4.3.3).
pub const UNBIND_RSP: u16 = UNBIND_REQ | RESPONSE_CLUSTER_FLAG;
/// Mgmt_Leave_rsp (2.4.4.4.5).
pub const MGMT_LEAVE_RSP: u16 = MGMT_LEAVE_REQ | RESPONSE_CLUSTER_FLAG;

impl_byte! {
    #[tag(u8)]
    /// ZDP status (2.4.5).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub enum Status {
        Success = 0x00,
        InvRequestType = 0x80,
        DeviceNotFound = 0x81,
        InvalidEp = 0x82,
        NotActive = 0x83,
        NotSupported = 0x84,
        Timeout = 0x85,
        NoMatch = 0x86,
        NoEntry = 0x88,
        NoDescriptor = 0x89,
        InsufficientSpace = 0x8a,
        NotPermitted = 0x8b,
        TableFull = 0x8c,
        NotAuthorized = 0x8d,
        DeviceBindingTableFull = 0x8e,
        InvalidIndex = 0x8f,
        #[fallback = true]
        Reserved(u8),
    }
}
