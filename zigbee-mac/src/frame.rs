//! MAC frame construction and classification, independent of any radio.
//!
//! Everything here is a pure function of its arguments: no radio handle, no
//! chip feature, no `alloc`. A backend builds the bytes here and hands them to
//! its own driver, which is what lets a second backend reuse the frame formats
//! rather than restate them.
//!
//! Frame layouts follow IEEE 802.15.4-2003; section references are in the
//! individual items.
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
use ieee802154::mac::command::CapabilityInformation;
use ieee802154::mac::command::Command;
use ieee802154::mac::security::SecurityContext;

use crate::mlme::A_BASE_SUPER_FRAME_DURATION;
use crate::mlme::MacError;
use crate::mlme::PanDescriptor;

/// The 2-byte FCS the radio computes itself (IEEE 802.15.4 7.2.1.8).
///
/// Every builder here returns the number of bytes it *wrote*, which excludes
/// these. Whether a driver wants them included in the length it is handed is
/// that driver's convention: `esp-radio` takes the frame with the placeholder
/// and overwrites it, while a driver that computes the FCS itself takes the
/// PSDU without it. The backend adds this where its own driver expects it, so
/// the frame layer never has to guess.
pub(crate) const FCS_LEN: usize = 2;

/// `aMaxPHYPacketSize` (IEEE 802.15.4 6.4.1).
pub(crate) const MAX_PHY_PACKET_SIZE: usize = 127;

/// A MAC sequence number generator (IEEE 802.15.4 7.2.1.2).
///
/// Seeded from the radio's RNG rather than zero: a fixed start re-uses low
/// numbers after every reboot, and a parent's duplicate filter drops those as
/// stale.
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

/// The source address to put in a frame: the assigned short address once there
/// is one, the extended address before that (IEEE 802.15.4 7.2.1.1.8).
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

/// Whether a destination is a MAC broadcast, which is never acknowledged
/// (IEEE 802.15.4 7.2.1.1.2). The NWK broadcast range 0xfff8-0xffff all maps
/// onto the single MAC broadcast address.
pub(crate) fn is_broadcast(address: Address) -> bool {
    matches!(address, Address::Short(_, ShortAddress(a)) if a >= 0xfff8)
}

/// [`is_broadcast`] for the optional destination of a received frame.
pub(crate) fn is_broadcast_destination(destination: Option<Address>) -> bool {
    destination.is_some_and(is_broadcast)
}

/// Collapse the NWK broadcast range onto the MAC broadcast address.
pub(crate) fn broadcast_destination(dest: Address) -> Address {
    Address::Short(dest.pan_id(), ShortAddress(0xffff))
}

/// Beacon request command (IEEE 802.15.4 7.3.7), hand-assembled because every
/// field is fixed but the sequence number.
///
/// Returns the buffer and the bytes written; the two trailing bytes are the FCS
/// placeholder (see [`FCS_LEN`]).
pub(crate) fn beacon_request(seq: u8) -> ([u8; 10], usize) {
    ([0x3, 0x8, seq, 0xff, 0xff, 0xff, 0xff, 0x7, 0x0, 0x0], 8)
}

/// Data request command (IEEE 802.15.4 7.3.4), the poll that asks a parent for
/// indirectly-queued data.
///
/// Returns the buffer and the bytes written. The length is not fixed — it
/// depends on `source`'s addressing mode — so a caller must transmit exactly
/// the slice it needs, never the whole array.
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

/// Association request command (IEEE 802.15.4 7.3.1).
///
/// Per 7.3.1.1 the caller passes the broadcast PAN as the source PAN and the
/// extended address as the source, since no short address is assigned yet.
/// Returns the buffer and the bytes written.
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

/// A MAC data frame carrying `payload` as the MAC service data unit.
///
/// Writes into `buf` and returns the bytes written. A payload too long for the
/// remaining space is truncated rather than rejected, matching what the frame
/// can physically carry; the space the FCS needs is always kept free.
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
    let payload_len = payload.len().min(buf.len() - hdr_len - FCS_LEN);
    buf[hdr_len..hdr_len + payload_len].copy_from_slice(&payload[..payload_len]);

    Ok(hdr_len + payload_len)
}

/// Copy a data frame's payload out, with its link quality.
///
/// Returns `None` for anything that is not a data frame — commands, beacons and
/// acknowledgements carry nothing for the layer above.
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

/// Build the PAN descriptor a scan reports for a received beacon
/// (IEEE 802.15.4 7.1.5.1.2), including the Zigbee-specific beacon payload.
///
/// Returns `None` if the Zigbee payload does not parse; a beacon from a
/// non-Zigbee network on the same channel is not an error.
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
            // logged through `MacError`, which already carries the
            // `Debug2Format` wrapper `byte::Error` needs to be printable under
            // defmt. Unlike `esp`, this module is compiled for every backend,
            // so the defmt build does reach this line.
            defmt_or_log::warn!(
                "[MLME-SCAN] failed to parse zigbee beacon: {}",
                MacError::from(e)
            );
            return None;
        }
    };

    Some(PanDescriptor {
        channel,
        coord_addr_mode: match source {
            Address::Short(_, _) => 0x2,
            Address::Extended(_, _) => 0x3,
        },
        coord_pan_id: source.pan_id().0.into(),
        coord_address: source,
        superframe_spec: beacon.superframe_spec,
        link_quality: lqi,
        security_use: header.has_security(),
        zigbee_beacon,
    })
}

/// How long a scan listens on one channel (IEEE 802.15.4 7.5.2.1.2), assuming
/// the 16 µs symbol period of the 2.4 GHz O-QPSK PHY.
pub(crate) fn scan_duration_max_us(duration: u8) -> u32 {
    16 * A_BASE_SUPER_FRAME_DURATION * (2 * (duration as u32) + 1)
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
        // the returned length must cover the bytes actually written and no
        // more: esp-radio is handed `written + FCS_LEN` and nrf-802154 just
        // `written`, so an off-by-two here puts padding on the air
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
    fn a_data_frame_keeps_the_fcs_space_free() {
        let mut buf = [0u8; MAX_PHY_PACKET_SIZE];
        let dest = Address::Short(PAN, ShortAddress(0x0000));
        let source = Some(Address::Short(PAN, ShortAddress(0x1234)));
        let written = data(1, dest, source, &[0xaa; 200], &mut buf).unwrap();
        assert_eq!(
            written + FCS_LEN,
            MAX_PHY_PACKET_SIZE,
            "a truncated payload must still leave room for the FCS"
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

    #[test]
    fn scan_duration_grows_as_2n_plus_1_superframes() {
        assert_eq!(scan_duration_max_us(0), 16 * A_BASE_SUPER_FRAME_DURATION);
        assert_eq!(
            scan_duration_max_us(1),
            16 * A_BASE_SUPER_FRAME_DURATION * 3
        );
        assert_eq!(
            scan_duration_max_us(3),
            16 * A_BASE_SUPER_FRAME_DURATION * 7
        );
    }
}
