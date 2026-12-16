//! Network Management server (2.4.4.4)

use embedded_hal_async::delay::DelayNs;
use zigbee_mac::mlme::Mlme;
use zigbee_mac::radio::RadioDriver;
use zigbee_types::ShortAddress;

use super::ZigbeeDevice;
use super::zdp_frame;
use super::zdp_response;
use crate::nwk::nlme::management::NlmeLeaveRequest;
use crate::nwk::nlme::management::NlmeLeaveStatus;
use crate::zdp;
use crate::zdp::Status;
use crate::zdp::management::MgmtLeaveReq;
use crate::zdp::management::MgmtLeaveRsp;

impl<R: RadioDriver, D: DelayNs + Clone> ZigbeeDevice<R, D> {
    // build a Mgmt_Leave_rsp payload (2.4.4.4.5); returns its length and the
    // NLME-LEAVE.request to issue once the response has been sent. only a
    // request naming this device (or the NULL address) is honored — removing
    // a child requires acting as its parent, which this stack does not support
    pub(super) fn build_mgmt_leave_rsp(
        &self,
        asdu: &[u8],
        destination: ShortAddress,
        out: &mut [u8],
    ) -> Option<(usize, Option<NlmeLeaveRequest>)> {
        let (seq, request) = zdp_frame::<MgmtLeaveReq>(asdu)?;

        let (status, leave) = if !request.targets(*self.nlme.nib().ieee_address()) {
            (NlmeLeaveStatus::UnknownDevice, None)
        } else if !self.nlme.accepts_leave_request(destination, true) {
            (NlmeLeaveStatus::NotAuthorized, None)
        } else {
            (
                NlmeLeaveStatus::Success,
                Some(NlmeLeaveRequest {
                    device_address: None,
                    remove_children: request.options.remove_children(),
                    rejoin: request.options.rejoin(),
                }),
            )
        };

        let response = MgmtLeaveRsp {
            status: leave_status(status),
        };
        let (_, len) = zdp_response(seq, zdp::MGMT_LEAVE_RSP, response, out)?;
        Some((len, leave))
    }
}

// the Mgmt_Leave_rsp status carries NOT_SUPPORTED, NOT_AUTHORIZED or any
// status code returned by NLME-LEAVE.confirm (2.4.4.4.5)
const fn leave_status(status: NlmeLeaveStatus) -> Status {
    match status {
        NlmeLeaveStatus::Success => Status::Success,
        NlmeLeaveStatus::InvalidRequest => Status::InvRequestType,
        NlmeLeaveStatus::UnknownDevice => Status::DeviceNotFound,
        NlmeLeaveStatus::MacError => Status::NotPermitted,
        NlmeLeaveStatus::NotAuthorized => Status::NotAuthorized,
    }
}
