//! Device and service discovery commands (2.4.3.1, 2.4.4.2)

use byte::BytesExt;
use byte::TryRead;
use byte::TryWrite;
use zigbee_macros::impl_byte;
use zigbee_types::IeeeAddress;
use zigbee_types::ShortAddress;

use super::Status;
use crate::apl::descriptors::node_descriptor::NodeDescriptor;
use crate::apl::descriptors::node_power_descriptor::NodePowerDescriptor;
use crate::apl::descriptors::simple_descriptor::ClusterList;
use crate::apl::descriptors::simple_descriptor::SimpleDescriptor;
use crate::nwk::nib::CapabilityInformation;

impl_byte! {
    #[tag(u8)]
    /// RequestType of an address request (2.4.3.1.1).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub enum RequestType {
        /// Report only the addressed device.
        Single = 0x00,
        /// Also report the devices associated with it.
        Extended = 0x01,
        #[fallback = true]
        Reserved(u8),
    }
}

impl_byte! {
    /// NWK_addr_req (2.4.3.1.1).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct NwkAddrReq {
        /// Address to be matched by the remote device.
        pub ieee_addr: IeeeAddress,
        pub request_type: RequestType,
        /// First associated device to report in an extended response.
        pub start_index: u8,
    }
}

impl_byte! {
    /// IEEE_addr_req (2.4.3.1.2).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct IeeeAddrReq {
        /// Address to be matched by the remote device.
        pub nwk_addr_of_interest: ShortAddress,
        pub request_type: RequestType,
        /// First associated device to report in an extended response.
        pub start_index: u8,
    }
}

/// NWK_addr_rsp and IEEE_addr_rsp (2.4.4.2.1/2.4.4.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct AddrRsp<'a> {
    pub status: Status,
    pub ieee_addr_remote_dev: IeeeAddress,
    pub nwk_addr_remote_dev: ShortAddress,
    /// Present in a successful extended response only.
    pub associated_devices: Option<AssociatedDevices<'a>>,
}

impl<'a, C: Default> TryRead<'a, C> for AddrRsp<'a> {
    fn try_read(bytes: &'a [u8], _: C) -> byte::Result<(Self, usize)> {
        let offset = &mut 0;
        let status = bytes.read_with(offset, ())?;
        let ieee_addr_remote_dev = bytes.read_with(offset, ())?;
        let nwk_addr_remote_dev = bytes.read_with(offset, ())?;
        // only the frame length tells an extended response apart
        let associated_devices = (status == Status::Success && *offset < bytes.len())
            .then(|| bytes.read_with(offset, ()))
            .transpose()?;
        let response = Self {
            status,
            ieee_addr_remote_dev,
            nwk_addr_remote_dev,
            associated_devices,
        };
        Ok((response, *offset))
    }
}

impl<C: Default> TryWrite<C> for AddrRsp<'_> {
    fn try_write(self, bytes: &mut [u8], _: C) -> byte::Result<usize> {
        let offset = &mut 0;
        bytes.write_with(offset, self.status, ())?;
        bytes.write_with(offset, self.ieee_addr_remote_dev, ())?;
        bytes.write_with(offset, self.nwk_addr_remote_dev, ())?;
        if let Some(associated_devices) = self.associated_devices {
            bytes.write_with(offset, associated_devices, ())?;
        }
        Ok(*offset)
    }
}

impl_byte! {
    /// Associated device list of an extended address response (2.4.4.2.1).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct AssociatedDevices<'a> {
        pub num_assoc_dev: u8,
        pub start_index: u8,
        /// Little-endian network addresses of the associated devices.
        #[ctx = byte::ctx::Bytes::Len(usize::from(num_assoc_dev) * 2)]
        #[ctx_write = ()]
        pub nwk_addr_assoc_dev_list: &'a [u8],
    }
}

impl_byte! {
    /// Node_Desc_req, Power_Desc_req and Active_EP_req
    /// (2.4.3.1.3/2.4.3.1.4/2.4.3.1.6).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct DescriptorReq {
        /// Device the descriptor is requested of.
        pub nwk_addr_of_interest: ShortAddress,
    }
}

impl_byte! {
    /// Simple_Desc_req (2.4.3.1.5).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct SimpleDescReq {
        /// Device the descriptor is requested of.
        pub nwk_addr_of_interest: ShortAddress,
        pub endpoint: u8,
    }
}

impl_byte! {
    /// Node_Desc_rsp (2.4.4.2.3).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct NodeDescRsp {
        pub status: Status,
        pub nwk_addr_of_interest: ShortAddress,
        /// Present on success only.
        #[parse_if = status == Status::Success]
        pub node_descriptor: Option<NodeDescriptor>,
    }
}

impl NodeDescRsp {
    /// Stack revision the responder complies with; `None` without a
    /// descriptor.
    pub fn stack_revision(&self) -> Option<u8> {
        self.node_descriptor
            .map(|descriptor| descriptor.server_mask.stack_compliance_revision())
    }
}

impl_byte! {
    /// Power_Desc_rsp (2.4.4.2.4).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct PowerDescRsp {
        pub status: Status,
        pub nwk_addr_of_interest: ShortAddress,
        /// Present on success only.
        #[parse_if = status == Status::Success]
        pub power_descriptor: Option<NodePowerDescriptor>,
    }
}

impl_byte! {
    /// Simple_Desc_rsp (2.4.4.2.5); build it with [`SimpleDescRsp::new`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct SimpleDescRsp<'a> {
        pub status: Status,
        pub nwk_addr_of_interest: ShortAddress,
        /// Length of the simple descriptor, zero without one.
        pub length: u8,
        #[parse_if = length > 0]
        pub simple_descriptor: Option<SimpleDescriptor<'a>>,
    }
}

impl<'a> SimpleDescRsp<'a> {
    /// A response carrying `simple_descriptor`, if any.
    pub fn new(
        status: Status,
        nwk_addr_of_interest: ShortAddress,
        simple_descriptor: Option<SimpleDescriptor<'a>>,
    ) -> Self {
        let length = simple_descriptor.map_or(0, |descriptor| descriptor.size());
        Self {
            status,
            nwk_addr_of_interest,
            length: u8::try_from(length).unwrap_or(u8::MAX),
            simple_descriptor,
        }
    }
}

impl_byte! {
    /// Active_EP_rsp (2.4.4.2.6); build it with [`ActiveEpRsp::new`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct ActiveEpRsp<'a> {
        pub status: Status,
        pub nwk_addr_of_interest: ShortAddress,
        pub active_ep_count: u8,
        #[ctx = byte::ctx::Bytes::Len(usize::from(active_ep_count))]
        #[ctx_write = ()]
        pub active_ep_list: &'a [u8],
    }
}

impl<'a> ActiveEpRsp<'a> {
    /// A response listing `active_ep_list`; error responses list none.
    pub fn new(
        status: Status,
        nwk_addr_of_interest: ShortAddress,
        active_ep_list: &'a [u8],
    ) -> Self {
        Self {
            status,
            nwk_addr_of_interest,
            active_ep_count: u8::try_from(active_ep_list.len()).unwrap_or(u8::MAX),
            active_ep_list,
        }
    }
}

impl_byte! {
    /// Match_Desc_req (2.4.3.1.7).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct MatchDescReq<'a> {
        /// Device whose endpoints are to be matched; a broadcast address
        /// matches every recipient.
        pub nwk_addr_of_interest: ShortAddress,
        /// Profile to match; `0xffff` matches any.
        pub profile_id: u16,
        pub input_clusters: ClusterList<'a>,
        pub output_clusters: ClusterList<'a>,
    }
}

impl MatchDescReq<'_> {
    /// Profile identifier matching every endpoint (2.4.4.2.7).
    pub const WILDCARD_PROFILE_ID: u16 = 0xffff;
}

impl_byte! {
    /// Match_Desc_rsp (2.4.4.2.7); build it with [`MatchDescRsp::new`] or
    /// [`MatchDescRsp::error`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct MatchDescRsp<'a> {
        pub status: Status,
        /// Present on success only (2.4.4.2.7 steps 2.b.iii, 4.b.ii, 6.b).
        #[parse_if = status == Status::Success]
        pub nwk_addr_of_interest: Option<ShortAddress>,
        pub match_length: u8,
        #[ctx = byte::ctx::Bytes::Len(usize::from(match_length))]
        #[ctx_write = ()]
        pub match_list: &'a [u8],
    }
}

impl<'a> MatchDescRsp<'a> {
    /// A successful response listing the matching endpoints.
    pub fn new(nwk_addr_of_interest: ShortAddress, match_list: &'a [u8]) -> Self {
        Self {
            status: Status::Success,
            nwk_addr_of_interest: Some(nwk_addr_of_interest),
            match_length: u8::try_from(match_list.len()).unwrap_or(u8::MAX),
            match_list,
        }
    }

    /// A response reporting `status` and no match.
    pub fn error(status: Status) -> Self {
        Self {
            status,
            nwk_addr_of_interest: None,
            match_length: 0,
            match_list: &[],
        }
    }
}

impl_byte! {
    /// Device_annce (2.4.3.1.11): broadcast by a device that has joined or
    /// rejoined a network.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct DeviceAnnce {
        pub nwk_addr: ShortAddress,
        pub ieee_addr: IeeeAddress,
        pub capability: CapabilityInformation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apl::descriptors::node_descriptor::DescriptorCapabilities;
    use crate::apl::descriptors::node_descriptor::FrequencyBands;
    use crate::apl::descriptors::node_descriptor::LogicalType;
    use crate::apl::descriptors::node_descriptor::MacCapabilities;
    use crate::apl::descriptors::node_descriptor::ServerMask;
    use crate::apl::descriptors::node_power_descriptor::CurrentPowerMode;
    use crate::apl::descriptors::node_power_descriptor::CurrentPowerSourceLevel;
    use crate::apl::descriptors::node_power_descriptor::PowerSource;
    use crate::apl::descriptors::node_power_descriptor::PowerSources;

    const NWK_ADDR: ShortAddress = ShortAddress(0x1234);

    const NODE: NodeDescriptor = NodeDescriptor {
        logical_type: LogicalType::EndDevice,
        complex_descriptor_available: false,
        user_descriptor_available: false,
        frequency_bands: FrequencyBands(0x08),
        mac_capabilities: MacCapabilities(0x88),
        manufacturer_code: 0x1037,
        maximum_buffer_size: 80,
        maximum_incoming_transfer_size: 128,
        server_mask: ServerMask(0),
        maximum_outgoing_transfer_size: 128,
        descriptor_capabilities: DescriptorCapabilities(0),
    };

    fn write(frame: impl TryWrite, out: &mut [u8]) -> &[u8] {
        let len = frame.try_write(out, ()).unwrap();
        &out[..len]
    }

    #[test]
    fn node_desc_rsp_layout() {
        let rsp = NodeDescRsp {
            status: Status::Success,
            nwk_addr_of_interest: NWK_ADDR,
            node_descriptor: Some(NODE),
        };
        let mut out = [0u8; 32];
        assert_eq!(
            write(rsp, &mut out),
            &[
                0x00, 0x34, 0x12, // status, NWKAddrOfInterest
                0x02, 0x40, 0x88, // logical type / freq band / mac flags
                0x37, 0x10, // manufacturer code
                0x50, // max buffer
                0x80, 0x00, // max incoming
                0x00, 0x00, // server mask
                0x80, 0x00, // max outgoing
                0x00, // descriptor capability
            ]
        );
    }

    #[test]
    fn node_desc_rsp_reads_the_stack_revision() {
        let rsp = NodeDescRsp {
            status: Status::Success,
            nwk_addr_of_interest: NWK_ADDR,
            node_descriptor: Some(NodeDescriptor {
                // stack revision 22 in the upper seven bits of the server mask
                server_mask: ServerMask(22 << 9),
                ..NODE
            }),
        };
        let mut out = [0u8; 32];
        let bytes = write(rsp, &mut out);
        let (read, _) = NodeDescRsp::try_read(bytes, ()).unwrap();
        assert_eq!(read, rsp);
        assert_eq!(read.stack_revision(), Some(22));

        // an error response carries no descriptor to read a revision from
        let (read, _) = NodeDescRsp::try_read(&[0x81, 0x34, 0x12], ()).unwrap();
        assert_eq!(read.node_descriptor, None);
        assert_eq!(read.stack_revision(), None);
    }

    #[test]
    fn power_desc_rsp_layout() {
        let rsp = PowerDescRsp {
            status: Status::Success,
            nwk_addr_of_interest: NWK_ADDR,
            power_descriptor: Some(NodePowerDescriptor {
                current_power_mode: CurrentPowerMode::Synchronized,
                available_power_sources: PowerSources::new(&[PowerSource::ConstantMainPower]),
                current_power_source: PowerSource::ConstantMainPower,
                current_power_source_level: CurrentPowerSourceLevel::Full,
            }),
        };
        let mut out = [0u8; 16];
        // current power mode | available sources << 4, current source | level << 4
        assert_eq!(write(rsp, &mut out), &[0x00, 0x34, 0x12, 0x10, 0xc1]);

        let error = PowerDescRsp {
            status: Status::DeviceNotFound,
            power_descriptor: None,
            ..rsp
        };
        assert_eq!(write(error, &mut out), &[0x81, 0x34, 0x12]);
    }

    #[test]
    fn simple_desc_rsp_layout() {
        let descriptor = SimpleDescriptor {
            endpoint: 1,
            profile_id: 0x0104,
            device_id: 0x0302,
            device_version: 1,
            input_clusters: ClusterList::new(&[0x0000, 0x0402]),
            output_clusters: ClusterList::new(&[0x0019]),
        };
        let mut out = [0u8; 32];
        let rsp = SimpleDescRsp::new(Status::Success, NWK_ADDR, Some(descriptor));
        assert_eq!(
            write(rsp, &mut out),
            &[
                0x00, 0x34, 0x12, // status, NWKAddrOfInterest
                0x0e, // length
                0x01, // endpoint
                0x04, 0x01, // profile id
                0x02, 0x03, // device id
                0x01, // device version
                0x02, 0x00, 0x00, 0x02, 0x04, // input count + clusters
                0x01, 0x19, 0x00, // output count + clusters
            ]
        );

        // a zero length replaces the descriptor
        let rsp = SimpleDescRsp::new(Status::NotActive, NWK_ADDR, None);
        assert_eq!(write(rsp, &mut out), &[0x83, 0x34, 0x12, 0x00]);
    }

    #[test]
    fn active_ep_rsp_keeps_the_count_on_error() {
        let mut out = [0u8; 16];
        let rsp = ActiveEpRsp::new(Status::Success, NWK_ADDR, &[1]);
        assert_eq!(write(rsp, &mut out), &[0x00, 0x34, 0x12, 0x01, 0x01]);

        let rsp = ActiveEpRsp::new(Status::InvRequestType, NWK_ADDR, &[]);
        assert_eq!(write(rsp, &mut out), &[0x80, 0x34, 0x12, 0x00]);
    }

    // NWKAddrOfInterest, ProfileID, then both cluster lists
    const MATCH_REQ: [u8; 12] = [
        0x34, 0x12, // NWKAddrOfInterest
        0x04, 0x01, // profile id 0x0104
        0x02, 0x00, 0x00, 0x02, 0x04, // 2 input clusters: 0x0000, 0x0402
        0x01, 0x19, 0x00, // 1 output cluster: 0x0019
    ];

    #[test]
    fn match_desc_req_lists() {
        let (req, _) = MatchDescReq::try_read(&MATCH_REQ, ()).unwrap();
        assert_eq!(req.nwk_addr_of_interest, NWK_ADDR);
        assert_eq!(req.profile_id, 0x0104);
        assert!(req.input_clusters.iter().eq([0x0000, 0x0402]));
        assert!(req.output_clusters.iter().eq([0x0019]));
    }

    #[test]
    fn match_desc_req_rejects_truncated_list() {
        // declares two input clusters but carries one and a half
        assert!(MatchDescReq::try_read(&MATCH_REQ[..7], ()).is_err());
        // missing the output cluster count entirely
        assert!(MatchDescReq::try_read(&MATCH_REQ[..9], ()).is_err());
        assert!(MatchDescReq::try_read(&[0x34], ()).is_err());
    }

    #[test]
    fn match_desc_rsp_error_omits_address() {
        let mut out = [0u8; 16];
        assert_eq!(
            write(MatchDescRsp::new(NWK_ADDR, &[1]), &mut out),
            &[0x00, 0x34, 0x12, 0x01, 0x01]
        );
        assert_eq!(
            write(MatchDescRsp::error(Status::InvRequestType), &mut out),
            &[0x80, 0x00]
        );
    }

    #[test]
    fn addr_rsp_layout() {
        let rsp = AddrRsp {
            status: Status::Success,
            ieee_addr_remote_dev: IeeeAddress(0x0011_2233_4455_6677),
            nwk_addr_remote_dev: NWK_ADDR,
            associated_devices: None,
        };
        let mut out = [0u8; 16];
        assert_eq!(
            write(rsp, &mut out),
            &[
                0x00, // status
                0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00, // IEEE addr (LE)
                0x34, 0x12, // NWK addr (LE)
            ]
        );

        // an extended response closes with an empty associated device list
        let extended = AddrRsp {
            associated_devices: Some(AssociatedDevices {
                num_assoc_dev: 0,
                start_index: 0,
                nwk_addr_assoc_dev_list: &[],
            }),
            ..rsp
        };
        let bytes = write(extended, &mut out);
        assert_eq!(&bytes[11..], &[0x00, 0x00]);
        assert_eq!(AddrRsp::try_read(bytes, ()).unwrap().0, extended);
    }

    #[test]
    fn addr_requests() {
        // IEEEAddress, RequestType, StartIndex
        let nwk = [0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00, 0x01, 0x00];
        let (request, _) = NwkAddrReq::try_read(&nwk, ()).unwrap();
        assert_eq!(request.ieee_addr, IeeeAddress(0x0011_2233_4455_6677));
        assert_eq!(request.request_type, RequestType::Extended);
        assert!(NwkAddrReq::try_read(&nwk[..8], ()).is_err());

        // NWKAddrOfInterest, RequestType, StartIndex
        let ieee = [0x34, 0x12, 0x00, 0x00];
        let (request, _) = IeeeAddrReq::try_read(&ieee, ()).unwrap();
        assert_eq!(request.nwk_addr_of_interest, NWK_ADDR);
        assert_eq!(request.request_type, RequestType::Single);
        assert!(IeeeAddrReq::try_read(&ieee[..2], ()).is_err());
    }
}
