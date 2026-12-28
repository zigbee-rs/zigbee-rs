use byte::BytesExt;
use ieee802154::mac::Address;
use ieee802154::mac::ExtendedAddress;
use ieee802154::mac::FrameContent;
use ieee802154::mac::FrameType;
use ieee802154::mac::FrameVersion;
use ieee802154::mac::Header;
use ieee802154::mac::PanId;
use ieee802154::mac::ShortAddress;
use ieee802154::mac::beacon::Beacon;
#[cfg(feature = "parent")]
use ieee802154::mac::beacon::GuaranteedTimeSlotInformation;
#[cfg(feature = "parent")]
use ieee802154::mac::beacon::PendingAddress;
#[cfg(feature = "parent")]
use ieee802154::mac::beacon::SuperframeSpecification;
#[cfg(feature = "parent")]
use ieee802154::mac::command::AssociationStatus;
use ieee802154::mac::command::CapabilityInformation;
use ieee802154::mac::command::Command;
use ieee802154::mac::security::SecurityContext;

use crate::mlme::A_BASE_SUPER_FRAME_DURATION;
use crate::mlme::MAX_SCAN_DURATION;
use crate::mlme::MacError;
use crate::mlme::PanDescriptor;

pub(crate) const FCS_LEN: usize = 2;

pub(crate) const MAX_PHY_PACKET_SIZE: usize = 127;

pub(crate) struct SeqNumber(u8);

impl SeqNumber {
    pub(crate) fn new(seed: u8) -> Self {
        Self(seed)
    }

    pub(crate) fn next(&mut self) -> u8 {
        self.0 = self.0.wrapping_add(1);
        self.0
    }
}

pub(crate) fn source_address(
    pan_id: PanId,
    short: Option<u16>,
    extended: ExtendedAddress,
) -> Address {
    match short {
        Some(short) => Address::Short(pan_id, ShortAddress(short)),
        None => Address::Extended(pan_id, extended),
    }
}

pub(crate) fn is_broadcast(address: Address) -> bool {
    matches!(address, Address::Short(_, ShortAddress(a)) if a >= 0xfff8)
}

pub(crate) fn is_broadcast_destination(destination: Option<Address>) -> bool {
    destination.is_some_and(is_broadcast)
}

pub(crate) fn broadcast_destination(dest: Address) -> Address {
    Address::Short(dest.pan_id(), ShortAddress(0xffff))
}

// the addresses this device answers to (7.5.6.2), as the hardware filter has
// them; a driver whose radio cannot filter is still safe above the trait
#[derive(Debug, Clone, Copy)]
pub(crate) struct AddressFilter {
    pub(crate) pan_id: Option<u16>,
    pub(crate) short_address: Option<u16>,
    pub(crate) ieee_address: u64,
    pub(crate) promiscuous: bool,
}

impl AddressFilter {
    pub(crate) fn accepts(&self, destination: Option<Address>) -> bool {
        if self.promiscuous {
            return true;
        }
        // a frame without a destination addresses the pan coordinator (7.2.1.1.3)
        let Some(destination) = destination else {
            return false;
        };
        let pan_id = destination.pan_id().0;
        if pan_id != PanId::broadcast().0 && self.pan_id.is_some_and(|own| own != pan_id) {
            return false;
        }
        if is_broadcast(destination) {
            return true;
        }
        match destination {
            Address::Short(_, ShortAddress(address)) => Some(address) == self.short_address,
            Address::Extended(_, ExtendedAddress(address)) => address == self.ieee_address,
        }
    }

    pub(crate) fn accepts_unicast(&self, destination: Option<Address>) -> bool {
        !is_broadcast_destination(destination) && self.accepts(destination)
    }
}

pub(crate) fn beacon_request(seq: u8) -> ([u8; 10], usize) {
    ([0x3, 0x8, seq, 0xff, 0xff, 0xff, 0xff, 0x7, 0x0, 0x0], 8)
}

pub(crate) fn data_request(
    seq: u8,
    dest: Address,
    source: Address,
) -> Result<([u8; 20], usize), MacError> {
    let header = Header {
        frame_type: FrameType::MacCommand,
        frame_pending: false,
        ack_request: true,
        pan_id_compress: true,
        seq_no_suppress: false,
        ie_present: false,
        version: FrameVersion::Ieee802154_2003,
        seq,
        destination: Some(dest),
        source: Some(source),
        auxiliary_security_header: None,
    };

    let mut buf = [0u8; 20];
    let offset = &mut 0;
    buf.write_with(offset, header, &Some(&mut SecurityContext::no_security()))?;
    buf.write_with(offset, FrameContent::Command(Command::DataRequest), ())?;

    Ok((buf, *offset))
}

pub(crate) fn association_request(
    seq: u8,
    dest: Address,
    source: Option<Address>,
    capabilities: CapabilityInformation,
) -> Result<([u8; 21], usize), MacError> {
    let header = Header {
        frame_type: FrameType::MacCommand,
        frame_pending: false,
        ack_request: true,
        pan_id_compress: false,
        seq_no_suppress: false,
        ie_present: false,
        version: FrameVersion::Ieee802154_2003,
        seq,
        destination: Some(dest),
        source,
        auxiliary_security_header: None,
    };

    let mut buf = [0u8; 21];
    let offset = &mut 0;
    buf.write_with(offset, header, &Some(&mut SecurityContext::no_security()))?;
    buf.write_with(
        offset,
        FrameContent::Command(Command::AssociationRequest(capabilities)),
        (),
    )?;

    Ok((buf, *offset))
}

pub(crate) fn data(
    seq: u8,
    dest: Address,
    source: Option<Address>,
    payload: &[u8],
    buf: &mut [u8; MAX_PHY_PACKET_SIZE],
) -> Result<usize, MacError> {
    let header = Header {
        frame_type: FrameType::Data,
        frame_pending: false,
        ack_request: !is_broadcast(dest),
        pan_id_compress: source.is_some(),
        seq_no_suppress: false,
        ie_present: false,
        version: FrameVersion::Ieee802154_2003,
        seq,
        destination: Some(dest),
        source,
        auxiliary_security_header: None,
    };

    let offset = &mut 0;
    buf.write_with(offset, header, &Some(&mut SecurityContext::no_security()))?;
    let hdr_len = *offset;
    if payload.len() > buf.len() - hdr_len - FCS_LEN {
        return Err(MacError::FrameTooLong);
    }
    buf[hdr_len..hdr_len + payload.len()].copy_from_slice(payload);

    Ok(hdr_len + payload.len())
}

#[cfg(feature = "parent")]
pub(crate) fn beacon(
    bsn: u8,
    source: Address,
    superframe_spec: SuperframeSpecification,
    payload: &[u8],
) -> Result<([u8; MAX_PHY_PACKET_SIZE], usize), MacError> {
    let header = Header {
        frame_type: FrameType::Beacon,
        frame_pending: false,
        ack_request: false,
        pan_id_compress: false,
        seq_no_suppress: false,
        ie_present: false,
        version: FrameVersion::Ieee802154_2003,
        seq: bsn,
        destination: None,
        source: Some(source),
        auxiliary_security_header: None,
    };
    let beacon = Beacon {
        superframe_spec,
        guaranteed_time_slot_info: GuaranteedTimeSlotInformation::new(),
        pending_address: PendingAddress::new(),
    };

    let mut buf = [0u8; MAX_PHY_PACKET_SIZE];
    let offset = &mut 0;
    buf.write_with(offset, header, &Some(&mut SecurityContext::no_security()))?;
    buf.write_with(offset, FrameContent::Beacon(beacon), ())?;
    if payload.len() > buf.len() - *offset - FCS_LEN {
        return Err(MacError::FrameTooLong);
    }
    buf[*offset..*offset + payload.len()].copy_from_slice(payload);

    Ok((buf, *offset + payload.len()))
}

// 7.3.1.2
#[cfg(feature = "parent")]
pub(crate) fn association_response(
    seq: u8,
    pan_id: PanId,
    device: ExtendedAddress,
    coordinator: ExtendedAddress,
    short_address: ShortAddress,
    status: AssociationStatus,
) -> Result<([u8; MAX_PHY_PACKET_SIZE], usize), MacError> {
    let header = Header {
        frame_type: FrameType::MacCommand,
        frame_pending: false,
        ack_request: true,
        pan_id_compress: true,
        seq_no_suppress: false,
        ie_present: false,
        version: FrameVersion::Ieee802154_2003,
        seq,
        destination: Some(Address::Extended(pan_id, device)),
        source: Some(Address::Extended(pan_id, coordinator)),
        auxiliary_security_header: None,
    };

    let mut buf = [0u8; MAX_PHY_PACKET_SIZE];
    let offset = &mut 0;
    buf.write_with(offset, header, &Some(&mut SecurityContext::no_security()))?;
    buf.write_with(
        offset,
        FrameContent::Command(Command::AssociationResponse(short_address, status)),
        (),
    )?;

    Ok((buf, *offset))
}

pub(crate) fn copy_data_payload(
    content: &FrameContent,
    payload: &[u8],
    lqi: u8,
    buf: &mut [u8],
) -> Option<(usize, u8)> {
    if !matches!(content, FrameContent::Data) {
        return None;
    }
    let len = payload.len().min(buf.len());
    buf[..len].copy_from_slice(&payload[..len]);
    Some((len, lqi))
}

pub(crate) fn pan_descriptor(
    header: &Header,
    beacon: &Beacon,
    payload: &[u8],
    channel: u8,
    lqi: u8,
) -> Option<PanDescriptor> {
    let source = header.source?;

    let zigbee_beacon = match payload.read_with(&mut 0, ()) {
        Ok(zb) => zb,
        Err(e) => {
            // `byte::Error` is not `defmt::Format`, so log it as `MacError`
            defmt_or_log::warn!(
                "[MLME-SCAN] failed to parse zigbee beacon: {}",
                MacError::from(e)
            );
            return None;
        }
    };

    Some(PanDescriptor::new(
        channel,
        source,
        beacon.superframe_spec,
        lqi,
        header.has_security(),
        zigbee_beacon,
    ))
}

pub(crate) fn scan_duration_max_us(duration: u8) -> u32 {
    // 7.1.11.1: aBaseSuperframeDuration * (2^n + 1) symbols, 16us each
    let superframes = (1u32 << duration.min(MAX_SCAN_DURATION)) + 1;
    16 * A_BASE_SUPER_FRAME_DURATION * superframes
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAN: PanId = PanId(0xfd01);
    const EXT: ExtendedAddress = ExtendedAddress(0xf4ce_36c3_781b_fcae);

    #[test]
    fn sequence_numbers_wrap_rather_than_overflow() {
        let mut seq = SeqNumber::new(0xfe);
        assert_eq!(seq.next(), 0xff);
        assert_eq!(seq.next(), 0x00);
    }

    #[test]
    fn source_address_prefers_the_assigned_short_address() {
        assert_eq!(
            source_address(PAN, Some(0x1234), EXT),
            Address::Short(PAN, ShortAddress(0x1234))
        );
        assert_eq!(source_address(PAN, None, EXT), Address::Extended(PAN, EXT));
    }

    #[test]
    fn the_whole_nwk_broadcast_range_is_a_mac_broadcast() {
        for address in [0xfff8, 0xfffc, 0xffff] {
            assert!(is_broadcast(Address::Short(PAN, ShortAddress(address))));
        }
        assert!(!is_broadcast(Address::Short(PAN, ShortAddress(0xfff7))));
        assert!(!is_broadcast(Address::Extended(PAN, EXT)));
        assert!(!is_broadcast_destination(None));
    }

    #[test]
    fn a_scan_window_is_exponential_in_its_duration() {
        // 7.1.11.1: aBaseSuperframeDuration * (2^n + 1) symbols of 16us, where
        // the exponent is what makes the range stop at 14
        assert_eq!(
            scan_duration_max_us(0),
            16 * A_BASE_SUPER_FRAME_DURATION * 2
        );
        assert_eq!(
            scan_duration_max_us(1),
            16 * A_BASE_SUPER_FRAME_DURATION * 3
        );
        assert_eq!(scan_duration_max_us(3), 138_240, "9 superframes");
        assert_eq!(scan_duration_max_us(5), 506_880, "33 superframes");
        assert_eq!(
            scan_duration_max_us(MAX_SCAN_DURATION),
            16 * A_BASE_SUPER_FRAME_DURATION * (16_384 + 1)
        );
        assert_eq!(
            scan_duration_max_us(u8::MAX),
            scan_duration_max_us(MAX_SCAN_DURATION),
            "a duration past the range must not shift out of a u32"
        );
    }

    #[test]
    fn the_address_filter_takes_only_frames_for_this_device() {
        // 7.5.6.2
        let filter = AddressFilter {
            pan_id: Some(PAN.0),
            short_address: Some(0x1234),
            ieee_address: EXT.0,
            promiscuous: false,
        };

        assert!(filter.accepts(Some(Address::Short(PAN, ShortAddress(0x1234)))));
        assert!(filter.accepts(Some(Address::Extended(PAN, EXT))));
        assert!(
            filter.accepts(Some(Address::Short(PAN, ShortAddress(0xffff)))),
            "the broadcast address"
        );
        assert!(
            filter.accepts(Some(Address::Extended(PanId::broadcast(), EXT))),
            "the broadcast pan, as an association response carries it"
        );

        assert!(!filter.accepts(Some(Address::Short(PAN, ShortAddress(0x5678)))));
        assert!(!filter.accepts(Some(Address::Extended(PAN, ExtendedAddress(EXT.0 ^ 0xff)))));
        assert!(
            !filter.accepts(Some(Address::Short(PanId(0x0042), ShortAddress(0x1234)))),
            "another pan"
        );
        assert!(!filter.accepts(None), "addressed to the pan coordinator");
    }

    #[test]
    fn the_address_filter_answers_to_no_short_address_before_one_is_assigned() {
        let filter = AddressFilter {
            pan_id: Some(PAN.0),
            short_address: None,
            ieee_address: EXT.0,
            promiscuous: false,
        };

        assert!(!filter.accepts(Some(Address::Short(PAN, ShortAddress(0x0000)))));
        assert!(
            filter.accepts(Some(Address::Extended(PAN, EXT))),
            "an association response still arrives"
        );
    }

    #[test]
    fn promiscuous_mode_takes_every_frame() {
        let filter = AddressFilter {
            pan_id: Some(PAN.0),
            short_address: Some(0x1234),
            ieee_address: EXT.0,
            promiscuous: true,
        };

        assert!(filter.accepts(None));
        assert!(filter.accepts(Some(Address::Short(PanId(0x0042), ShortAddress(0x5678)))));
    }

    #[test]
    fn broadcast_destinations_collapse_onto_0xffff() {
        assert_eq!(
            broadcast_destination(Address::Short(PAN, ShortAddress(0xfffd))),
            Address::Short(PAN, ShortAddress(0xffff))
        );
    }

    #[test]
    fn beacon_requests_carry_only_the_sequence_number() {
        let (frame, _) = beacon_request(0x42);
        assert_eq!(frame[2], 0x42);
        assert_eq!(frame[0..2], [0x3, 0x8]);
    }

    #[test]
    fn a_data_request_is_shorter_with_a_short_source_address() {
        let dest = Address::Short(PAN, ShortAddress(0x0000));
        let (_, short_len) =
            data_request(1, dest, Address::Short(PAN, ShortAddress(0x1234))).unwrap();
        let (_, extended_len) = data_request(1, dest, Address::Extended(PAN, EXT)).unwrap();
        assert!(
            short_len < extended_len,
            "short {short_len} should be shorter than extended {extended_len}"
        );
    }

    #[test]
    fn builders_report_written_bytes_and_leave_the_fcs_to_the_driver() {
        // an off-by-two here puts padding on the air
        let dest = Address::Short(PAN, ShortAddress(0x0000));
        let source = Address::Short(PAN, ShortAddress(0x1234));
        let (buf, written) = data_request(7, dest, source).unwrap();
        let last_set = buf.iter().rposition(|b| *b != 0).unwrap() + 1;
        assert_eq!(
            written, last_set,
            "written {written} vs last non-zero {last_set}"
        );
        assert!(written + FCS_LEN <= buf.len());

        let (_, written) = beacon_request(7);
        assert_eq!(written + FCS_LEN, 10, "the buffer holds the placeholder");
    }

    #[test]
    fn a_data_frame_refuses_a_payload_that_does_not_fit() {
        let mut buf = [0u8; MAX_PHY_PACKET_SIZE];
        let source = Address::Short(PAN, ShortAddress(0x1234));
        let dest = Address::Short(PAN, ShortAddress(0x0000));
        let payload = [0xaa; MAX_PHY_PACKET_SIZE];

        let hdr_len = data(1, dest, Some(source), &[], &mut buf).unwrap();
        let capacity = MAX_PHY_PACKET_SIZE - hdr_len - FCS_LEN;

        assert_eq!(
            data(2, dest, Some(source), &payload[..capacity], &mut buf).unwrap(),
            MAX_PHY_PACKET_SIZE - FCS_LEN,
            "the largest payload that leaves room for the fcs"
        );
        assert!(
            matches!(
                data(3, dest, Some(source), &payload[..=capacity], &mut buf),
                Err(MacError::FrameTooLong)
            ),
            "one byte more is refused, not cut short"
        );
    }

    #[test]
    fn broadcast_data_frames_do_not_request_an_acknowledgement() {
        let mut buf = [0u8; MAX_PHY_PACKET_SIZE];
        let broadcast = Address::Short(PAN, ShortAddress(0xffff));
        let unicast = Address::Short(PAN, ShortAddress(0x0000));
        let source = Some(Address::Short(PAN, ShortAddress(0x1234)));

        data(1, broadcast, source, b"hello", &mut buf).unwrap();
        // frame control bit 5 is the ack-request flag
        assert_eq!(buf[0] & 0x20, 0, "broadcast must not ask for an ack");

        let mut buf = [0u8; MAX_PHY_PACKET_SIZE];
        data(1, unicast, source, b"hello", &mut buf).unwrap();
        assert_eq!(buf[0] & 0x20, 0x20, "unicast must ask for an ack");
    }

    #[test]
    fn only_data_frames_yield_a_payload() {
        let mut buf = [0u8; 16];
        assert_eq!(
            copy_data_payload(&FrameContent::Data, b"abc", 0x55, &mut buf),
            Some((3, 0x55))
        );
        assert_eq!(&buf[..3], b"abc");
        assert_eq!(
            copy_data_payload(
                &FrameContent::Command(Command::DataRequest),
                b"abc",
                0x55,
                &mut buf
            ),
            None
        );
    }

    #[test]
    fn a_payload_longer_than_the_buffer_is_truncated() {
        let mut buf = [0u8; 2];
        assert_eq!(
            copy_data_payload(&FrameContent::Data, b"abcdef", 1, &mut buf),
            Some((2, 1))
        );
    }
}
