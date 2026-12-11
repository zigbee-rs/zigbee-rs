//! Network management commands (2.4.3.3, 2.4.4.4)

use zigbee_macros::impl_byte;
use zigbee_types::IeeeAddress;

use super::Status;

const REMOVE_CHILDREN: u8 = 0b0100_0000;
const REJOIN: u8 = 0b1000_0000;

impl_byte! {
    /// Mgmt_Leave_req (2.4.3.3.5).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct MgmtLeaveReq {
        /// Device to remove; zero addresses the recipient itself.
        pub device_address: IeeeAddress,
        pub options: LeaveOptions,
    }
}

impl MgmtLeaveReq {
    /// Whether the request asks `own` to leave.
    pub fn targets(&self, own: IeeeAddress) -> bool {
        self.device_address.0 == 0 || self.device_address == own
    }
}

impl_byte! {
    /// Remove Children and Rejoin flags of a Mgmt_Leave_req (2.4.3.3.5).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct LeaveOptions(pub u8);
}

impl LeaveOptions {
    /// Whether the children of the device leave too.
    pub const fn remove_children(self) -> bool {
        self.0 & REMOVE_CHILDREN != 0
    }

    /// Whether the device rejoins after leaving.
    pub const fn rejoin(self) -> bool {
        self.0 & REJOIN != 0
    }
}

impl_byte! {
    /// Mgmt_Leave_rsp (2.4.4.4.5).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct MgmtLeaveRsp {
        pub status: Status,
    }
}

#[cfg(test)]
mod tests {
    use byte::TryRead;

    use super::*;

    const OWN: IeeeAddress = IeeeAddress(0x0011_2233_4455_6677);

    #[test]
    fn mgmt_leave_req_null_address_targets_the_recipient() {
        let asdu = [0, 0, 0, 0, 0, 0, 0, 0, 0b1100_0000];
        let (req, _) = MgmtLeaveReq::try_read(&asdu, ()).unwrap();
        assert!(req.targets(OWN));
        assert!(req.options.remove_children());
        assert!(req.options.rejoin());
    }

    #[test]
    fn mgmt_leave_req_targets_device() {
        let asdu = [0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00, 0x00];
        let (req, _) = MgmtLeaveReq::try_read(&asdu, ()).unwrap();
        assert!(req.targets(OWN));
        assert!(!req.targets(IeeeAddress(1)));
        assert!(!req.options.remove_children());
        assert!(!req.options.rejoin());

        assert!(MgmtLeaveReq::try_read(&asdu[..2], ()).is_err());
    }
}
