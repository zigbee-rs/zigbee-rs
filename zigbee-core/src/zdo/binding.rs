//! Binding Table server (2.4.4.3)

use byte::TryRead;
use embedded_hal_async::delay::DelayNs;
use zigbee_mac::mlme::Mlme;
use zigbee_mac::radio::RadioDriver;

use super::ZigbeeDevice;
use crate::apl::descriptors::DeviceDescriptors;
use crate::aps::apsme::ApsmeSap;
use crate::aps::apsme::basemgt::ApsmeBindRequest;
use crate::aps::apsme::basemgt::ApsmeBindRequestStatus;
use crate::aps::apsme::basemgt::ApsmeUnbindRequest;
use crate::aps::apsme::basemgt::ApsmeUnbindRequestStatus;
use crate::aps::binding::BindingAddrMode;
use crate::aps::types::Address;
use crate::aps::types::SrcEndpoint;
use crate::zdp::Status;
use crate::zdp::binding::BindDestination;
use crate::zdp::binding::BindReq;
use crate::zdp::binding::BindRsp;

impl<R: RadioDriver, D: DelayNs + Clone> ZigbeeDevice<R, D> {
    // answer a Bind_req or Unbind_req (2.4.3.2.2/2.4.3.2.3) with its
    // transaction sequence number; a malformed request is NOT_SUPPORTED
    pub(super) fn answer_bind_req(
        &self,
        asdu: &[u8],
        cfg: &DeviceDescriptors<'_>,
        bind: bool,
    ) -> Option<(u8, BindRsp)> {
        let (&seq, payload) = asdu.split_first()?;
        let status = BindReq::try_read(payload, ()).map_or(Status::NotSupported, |(request, _)| {
            self.apply_bind_req(request, cfg, bind)
        });
        Some((seq, BindRsp { status }))
    }

    // apply a Bind_req or Unbind_req to the binding table. only bindings
    // sourced at this device are accepted: this stack does not keep a binding
    // table cache on behalf of others
    fn apply_bind_req(&self, request: BindReq, cfg: &DeviceDescriptors<'_>, bind: bool) -> Status {
        if request.src_address != *self.nlme.nib().ieee_address() {
            return Status::NotSupported;
        }
        let Ok(src_endpoint) = SrcEndpoint::new(request.src_endpoint) else {
            return Status::InvalidEp;
        };
        if cfg.simple_descriptor(request.src_endpoint).is_none() {
            return Status::InvalidEp;
        }

        let (dst_addr_mode, dst_address, dst_endpoint) = match request.destination {
            BindDestination::Device(device) => (
                BindingAddrMode::Device,
                Address::Extended(device.ieee.0),
                device.endpoint,
            ),
            BindDestination::Group(group) => (BindingAddrMode::Group, Address::Group(group.0), 0),
            BindDestination::Reserved(_) => return Status::NotSupported,
        };

        let bind_request = ApsmeBindRequest {
            src_address: Address::Extended(request.src_address.0),
            src_endpoint,
            cluster_id: request.cluster_id,
            dst_addr_mode,
            dst_address,
            dst_endpoint,
        };

        if bind {
            return match self.apsme.bind_request(bind_request).status {
                ApsmeBindRequestStatus::Success => Status::Success,
                ApsmeBindRequestStatus::TableFull => Status::TableFull,
                _ => Status::NotSupported,
            };
        }

        let unbind_request = ApsmeUnbindRequest {
            src_address: bind_request.src_address,
            src_endpoint: bind_request.src_endpoint,
            cluster_id: bind_request.cluster_id,
            dst_addr_mode: bind_request.dst_addr_mode,
            dst_address: bind_request.dst_address,
            dst_endpoint: bind_request.dst_endpoint,
        };
        match self.apsme.unbind_request(unbind_request).status {
            ApsmeUnbindRequestStatus::Success => Status::Success,
            ApsmeUnbindRequestStatus::InvalidBinding => Status::NoEntry,
            ApsmeUnbindRequestStatus::IllegalRequest => Status::NotSupported,
        }
    }
}
