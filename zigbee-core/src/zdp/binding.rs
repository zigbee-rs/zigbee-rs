//! Bind, unbind and bind management commands (2.4.3.2, 2.4.4.3)

use zigbee_macros::impl_byte;
use zigbee_types::IeeeAddress;

use super::Status;

impl_byte! {
    /// Bind_req and Unbind_req (2.4.3.2.2/2.4.3.2.3).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct BindReq {
        /// Source of the binding.
        pub src_address: IeeeAddress,
        pub src_endpoint: u8,
        pub cluster_id: u16,
        pub destination: BindDestination,
    }
}

impl_byte! {
    #[tag(u8)]
    /// Destination of a binding, by addressing mode (2.4.3.2.2).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub enum BindDestination {
        /// A group of devices.
        #[tag_value = 0x01]
        Group(GroupAddress),
        /// One endpoint of one device.
        #[tag_value = 0x03]
        Device(DeviceEndpoint),
        #[fallback = true]
        Reserved(u8),
    }
}

impl_byte! {
    /// 16-bit group address.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct GroupAddress(pub u16);
}

impl_byte! {
    /// An endpoint on a device addressed by its IEEE address.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct DeviceEndpoint {
        pub ieee: IeeeAddress,
        pub endpoint: u8,
    }
}

impl_byte! {
    /// Bind_rsp and Unbind_rsp (2.4.4.3.2/2.4.4.3.3).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct BindRsp {
        pub status: Status,
    }
}

#[cfg(test)]
mod tests {
    use byte::TryRead;

    use super::*;

    #[test]
    fn bind_req_device_and_group_modes() {
        // SrcAddress, SrcEndp, ClusterID, DstAddrMode=0x03, DstAddress, DstEndp
        let device = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x0a, 0x02, 0x04, 0x03, 0x01, 0x02,
            0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x01,
        ];
        let (request, _) = BindReq::try_read(&device, ()).unwrap();
        assert_eq!(request.src_address, IeeeAddress(0x8877_6655_4433_2211));
        assert_eq!(request.src_endpoint, 0x0a);
        assert_eq!(request.cluster_id, 0x0402);
        assert_eq!(
            request.destination,
            BindDestination::Device(DeviceEndpoint {
                ieee: IeeeAddress(0x0807_0605_0403_0201),
                endpoint: 0x01,
            })
        );

        // DstAddrMode=0x01 carries a group address and no endpoint
        let group = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x0a, 0x02, 0x04, 0x01, 0x34, 0x12,
        ];
        let (request, _) = BindReq::try_read(&group, ()).unwrap();
        assert_eq!(
            request.destination,
            BindDestination::Group(GroupAddress(0x1234))
        );

        // a truncated device-mode request is rejected
        assert!(BindReq::try_read(&device[..device.len() - 1], ()).is_err());
        // an unknown addressing mode is kept as reserved
        let mut unknown = device;
        unknown[11] = 0x02;
        let (request, _) = BindReq::try_read(&unknown, ()).unwrap();
        assert_eq!(request.destination, BindDestination::Reserved(0x02));
    }
}
