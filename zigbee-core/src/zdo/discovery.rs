//! Device and Service Discovery server (2.4.4.2)

use embedded_hal_async::delay::DelayNs;
use zigbee_mac::mlme::Mlme;
use zigbee_mac::radio::RadioDriver;
use zigbee_types::IeeeAddress;
use zigbee_types::ShortAddress;

use super::ZigbeeDevice;
use crate::apl::descriptors::DeviceDescriptors;
use crate::apl::descriptors::node_descriptor::LogicalType;
use crate::apl::descriptors::simple_descriptor::SimpleDescriptor;
use crate::nwk::nib::NWK_BROADCAST_ADDRESS_MIN;
use crate::zdp::Status;
use crate::zdp::discovery::ActiveEpRsp;
use crate::zdp::discovery::AddrRsp;
use crate::zdp::discovery::AssociatedDevices;
use crate::zdp::discovery::DescriptorReq;
use crate::zdp::discovery::IeeeAddrReq;
use crate::zdp::discovery::MatchDescReq;
use crate::zdp::discovery::MatchDescRsp;
use crate::zdp::discovery::NodeDescRsp;
use crate::zdp::discovery::NwkAddrReq;
use crate::zdp::discovery::PowerDescRsp;
use crate::zdp::discovery::RequestType;
use crate::zdp::discovery::SimpleDescReq;
use crate::zdp::discovery::SimpleDescRsp;

// an endpoint appears at most once in an ActiveEPList or MatchList
// (2.4.4.2.7 step 3.b)
pub(super) const MAX_ENDPOINTS: usize = 16;

impl<R: RadioDriver, D: DelayNs + Clone> ZigbeeDevice<R, D> {
    fn own_nwk_addr(&self) -> ShortAddress {
        ShortAddress(self.nlme.nib().network_address())
    }

    // the status a request about `nwk_addr_of_interest` is answered with,
    // None to stay silent: a descriptor request naming another device is not
    // answered with our own descriptors (2.4.4.2.3-2.4.4.2.6)
    fn descriptor_req_status(
        &self,
        nwk_addr_of_interest: ShortAddress,
        broadcast: bool,
        cfg: &DeviceDescriptors<'_>,
    ) -> Option<Status> {
        if nwk_addr_of_interest == self.own_nwk_addr() {
            return Some(Status::Success);
        }
        (!broadcast).then(|| discovery_error(cfg))
    }

    pub(super) fn answer_node_desc_req(
        &self,
        request: DescriptorReq,
        broadcast: bool,
        cfg: &DeviceDescriptors<'_>,
    ) -> Option<NodeDescRsp> {
        let status = self.descriptor_req_status(request.nwk_addr_of_interest, broadcast, cfg)?;
        Some(NodeDescRsp {
            status,
            nwk_addr_of_interest: request.nwk_addr_of_interest,
            node_descriptor: (status == Status::Success).then_some(cfg.node),
        })
    }

    pub(super) fn answer_power_desc_req(
        &self,
        request: DescriptorReq,
        broadcast: bool,
        cfg: &DeviceDescriptors<'_>,
    ) -> Option<PowerDescRsp> {
        let status = self.descriptor_req_status(request.nwk_addr_of_interest, broadcast, cfg)?;
        Some(PowerDescRsp {
            status,
            nwk_addr_of_interest: request.nwk_addr_of_interest,
            power_descriptor: (status == Status::Success).then_some(cfg.power),
        })
    }

    // an endpoint without a simple descriptor is answered with NOT_ACTIVE
    // (2.4.4.2.5)
    pub(super) fn answer_simple_desc_req<'a>(
        &self,
        request: SimpleDescReq,
        broadcast: bool,
        cfg: &DeviceDescriptors<'a>,
    ) -> Option<SimpleDescRsp<'a>> {
        let status = self.descriptor_req_status(request.nwk_addr_of_interest, broadcast, cfg)?;
        let descriptor = cfg.simple_descriptor(request.endpoint).copied();
        let (status, descriptor) = match (status, descriptor) {
            (Status::Success, None) => (Status::NotActive, None),
            (Status::Success, descriptor) => (Status::Success, descriptor),
            (error, _) => (error, None),
        };
        Some(SimpleDescRsp::new(
            status,
            request.nwk_addr_of_interest,
            descriptor,
        ))
    }

    pub(super) fn answer_active_ep_req<'b>(
        &self,
        request: DescriptorReq,
        broadcast: bool,
        cfg: &DeviceDescriptors<'_>,
        endpoints: &'b mut [u8; MAX_ENDPOINTS],
    ) -> Option<ActiveEpRsp<'b>> {
        let status = self.descriptor_req_status(request.nwk_addr_of_interest, broadcast, cfg)?;
        let count = if status == Status::Success {
            collect_endpoints(cfg.endpoints.iter(), endpoints)
        } else {
            0
        };
        Some(ActiveEpRsp::new(
            status,
            request.nwk_addr_of_interest,
            &endpoints[..count],
        ))
    }

    // answer a Match_Desc_req (2.4.4.2.7) about this device: a broadcast about
    // another device (step 2.a) or without a match (step 5) stays silent. a
    // request about another device is answered with INV_REQUESTTYPE by an end
    // device (step 2.b) and with DEVICE_NOT_FOUND by a router, which keeps no
    // cached simple descriptors for its children (step 4.b)
    pub(super) fn answer_match_desc_req<'b>(
        &self,
        request: &MatchDescReq<'_>,
        broadcast: bool,
        cfg: &DeviceDescriptors<'_>,
        matches: &'b mut [u8; MAX_ENDPOINTS],
    ) -> Option<MatchDescRsp<'b>> {
        let nwk_addr = self.own_nwk_addr();
        let about_us = request.nwk_addr_of_interest == nwk_addr
            || request.nwk_addr_of_interest.0 >= NWK_BROADCAST_ADDRESS_MIN;

        if !about_us {
            // an end device answers nothing about another device (step 2.a);
            // a router still reports DEVICE_NOT_FOUND (step 4.b)
            if broadcast && cfg.node.logical_type == LogicalType::EndDevice {
                return None;
            }
            return Some(MatchDescRsp::error(discovery_error(cfg)));
        }

        let matching = cfg.endpoints.iter().filter(|e| matches_request(e, request));
        let count = collect_endpoints(matching, matches);
        if count == 0 && broadcast {
            return None;
        }
        Some(MatchDescRsp::new(nwk_addr, &matches[..count]))
    }

    // answer a NWK_addr_req (2.4.4.2.1). only a request naming this device is
    // answered with its addresses — replying to every lookup would poison the
    // requester's address map. a broadcast that names another device stays
    // silent, a unicast reports DEVICE_NOT_FOUND
    pub(super) fn answer_nwk_addr_req(
        &self,
        request: NwkAddrReq,
        broadcast: bool,
        cfg: &DeviceDescriptors<'_>,
    ) -> Option<AddrRsp<'static>> {
        let about_us = request.ieee_addr == *self.nlme.nib().ieee_address();
        // the error path echoes the requested address, leaving the one this
        // device cannot resolve unknown
        let unknown = (request.ieee_addr, ShortAddress::default());
        self.answer_addr_req(about_us, request.request_type, unknown, broadcast, cfg)
    }

    // answer an IEEE_addr_req (2.4.4.2.2), like a NWK_addr_req
    pub(super) fn answer_ieee_addr_req(
        &self,
        request: IeeeAddrReq,
        broadcast: bool,
        cfg: &DeviceDescriptors<'_>,
    ) -> Option<AddrRsp<'static>> {
        let about_us = request.nwk_addr_of_interest == self.own_nwk_addr();
        let unknown = (IeeeAddress(u64::MAX), request.nwk_addr_of_interest);
        self.answer_addr_req(about_us, request.request_type, unknown, broadcast, cfg)
    }

    fn answer_addr_req(
        &self,
        about_us: bool,
        request_type: RequestType,
        (asked_ieee, asked_nwk): (IeeeAddress, ShortAddress),
        broadcast: bool,
        cfg: &DeviceDescriptors<'_>,
    ) -> Option<AddrRsp<'static>> {
        if !about_us {
            return (!broadcast).then(|| AddrRsp {
                status: discovery_error(cfg),
                ieee_addr_remote_dev: asked_ieee,
                nwk_addr_remote_dev: asked_nwk,
                associated_devices: None,
            });
        }

        // this device reports no associated devices, as only a parent keeps
        // that list
        let (status, associated_devices) = match request_type {
            RequestType::Single => (Status::Success, None),
            RequestType::Extended => (
                Status::Success,
                Some(AssociatedDevices {
                    num_assoc_dev: 0,
                    start_index: 0,
                    nwk_addr_assoc_dev_list: &[],
                }),
            ),
            RequestType::Reserved(_) => (Status::InvRequestType, None),
        };
        Some(AddrRsp {
            status,
            ieee_addr_remote_dev: *self.nlme.nib().ieee_address(),
            nwk_addr_remote_dev: self.own_nwk_addr(),
            associated_devices,
        })
    }
}

// the status a discovery request about another device is answered with
// (2.4.4.2.7 steps 2.b/4.b): an end device answers for itself only, a router
// keeps no cached descriptors for its children
fn discovery_error(cfg: &DeviceDescriptors<'_>) -> Status {
    if cfg.node.logical_type == LogicalType::EndDevice {
        Status::InvRequestType
    } else {
        Status::DeviceNotFound
    }
}

// 2.4.4.2.7.1.1: the profile matches, or is the wildcard, and a requested
// input or output cluster is served
fn matches_request(endpoint: &SimpleDescriptor<'_>, request: &MatchDescReq<'_>) -> bool {
    let profile_matches = request.profile_id == MatchDescReq::WILDCARD_PROFILE_ID
        || request.profile_id == endpoint.profile_id;
    profile_matches
        && (request
            .input_clusters
            .iter()
            .any(|cluster| endpoint.input_clusters.contains(cluster))
            || request
                .output_clusters
                .iter()
                .any(|cluster| endpoint.output_clusters.contains(cluster)))
}

fn collect_endpoints<'a>(
    endpoints: impl Iterator<Item = &'a SimpleDescriptor<'a>>,
    out: &mut [u8; MAX_ENDPOINTS],
) -> usize {
    out.iter_mut()
        .zip(endpoints)
        .map(|(slot, descriptor)| *slot = descriptor.endpoint)
        .count()
}

#[cfg(test)]
mod tests {
    use byte::TryRead;

    use super::*;
    use crate::apl::descriptors::simple_descriptor::ClusterList;

    const ENDPOINT: SimpleDescriptor = SimpleDescriptor {
        endpoint: 1,
        profile_id: 0x0104,
        device_id: 0x0302,
        device_version: 1,
        input_clusters: ClusterList::new(&[0x0000, 0x0402]),
        output_clusters: ClusterList::new(&[0x0019]),
    };

    // NWKAddrOfInterest, ProfileID, then both cluster lists
    fn matches(request: &[u8]) -> bool {
        let (request, _) = MatchDescReq::try_read(request, ()).unwrap();
        matches_request(&ENDPOINT, &request)
    }

    #[test]
    fn matches_by_input_cluster() {
        assert!(matches(&[0x34, 0x12, 0x04, 0x01, 0x01, 0x02, 0x04, 0x00]));
    }

    #[test]
    fn matches_by_output_cluster() {
        assert!(matches(&[0x34, 0x12, 0x04, 0x01, 0x00, 0x01, 0x19, 0x00]));
    }

    #[test]
    fn wildcard_profile_matches_any_profile() {
        assert!(matches(&[0x34, 0x12, 0xff, 0xff, 0x01, 0x02, 0x04, 0x00]));
    }

    #[test]
    fn rejects_wrong_profile_and_unknown_cluster() {
        // right cluster, wrong profile
        assert!(!matches(&[0x34, 0x12, 0x09, 0x01, 0x01, 0x02, 0x04, 0x00]));
        // right profile, cluster not served
        assert!(!matches(&[0x34, 0x12, 0x04, 0x01, 0x01, 0x06, 0x00, 0x00]));
    }
}
