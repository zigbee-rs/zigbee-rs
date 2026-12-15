//! Node Descriptor
//!
//! See Section 2.3.2.3
//!
//! The node descriptor contains information about the capabilities of the
//! Zigbee node and is mandatory for each node.  There shall be only one node
//! descriptor in a node.

use byte::BytesExt;
use byte::TryRead;
use byte::TryWrite;
use zigbee_macros::impl_byte;

const LOGICAL_TYPE_MASK: u8 = 0b111;
const COMPLEX_DESCRIPTOR_BIT: u8 = 3;
const USER_DESCRIPTOR_BIT: u8 = 4;
// frequency band sits above the 3 always-zero APS flag bits (2.3.2.3.4)
const FREQUENCY_BAND_SHIFT: u8 = 3;

/// The node descriptor (2.3.2.3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct NodeDescriptor {
    /// Device type of the node.
    pub logical_type: LogicalType,
    /// Whether a complex descriptor is available.
    pub complex_descriptor_available: bool,
    /// Whether a user descriptor is available.
    pub user_descriptor_available: bool,
    /// Supported frequency bands.
    pub frequency_bands: FrequencyBands,
    /// MAC capabilities of the node.
    pub mac_capabilities: MacCapabilities,
    /// Manufacturer code allocated by the Connectivity Standards Alliance.
    pub manufacturer_code: u16,
    /// Maximum NSDU size in octets.
    pub maximum_buffer_size: u8,
    /// Maximum ASDU size in octets the node can receive.
    pub maximum_incoming_transfer_size: u16,
    /// System server capabilities and stack compliance revision.
    pub server_mask: ServerMask,
    /// Maximum ASDU size in octets the node can send.
    pub maximum_outgoing_transfer_size: u16,
    /// Descriptor capabilities.
    pub descriptor_capabilities: DescriptorCapabilities,
}

impl<C: Default> TryRead<'_, C> for NodeDescriptor {
    fn try_read(bytes: &[u8], _: C) -> byte::Result<(Self, usize)> {
        let offset = &mut 0;
        let flags: u8 = bytes.read_with(offset, byte::LE)?;
        let bands: u8 = bytes.read_with(offset, byte::LE)?;
        let (logical_type, _) = LogicalType::try_read(&[flags & LOGICAL_TYPE_MASK], ())?;
        let descriptor = Self {
            logical_type,
            complex_descriptor_available: flags & (1 << COMPLEX_DESCRIPTOR_BIT) != 0,
            user_descriptor_available: flags & (1 << USER_DESCRIPTOR_BIT) != 0,
            frequency_bands: FrequencyBands(bands >> FREQUENCY_BAND_SHIFT),
            mac_capabilities: bytes.read_with(offset, byte::LE)?,
            manufacturer_code: bytes.read_with(offset, byte::LE)?,
            maximum_buffer_size: bytes.read_with(offset, byte::LE)?,
            maximum_incoming_transfer_size: bytes.read_with(offset, byte::LE)?,
            server_mask: bytes.read_with(offset, byte::LE)?,
            maximum_outgoing_transfer_size: bytes.read_with(offset, byte::LE)?,
            descriptor_capabilities: bytes.read_with(offset, byte::LE)?,
        };
        Ok((descriptor, *offset))
    }
}

impl<C: Default> TryWrite<C> for NodeDescriptor {
    fn try_write(self, bytes: &mut [u8], _: C) -> byte::Result<usize> {
        let offset = &mut 0;
        let flags = (self.logical_type.bits() & LOGICAL_TYPE_MASK)
            | (u8::from(self.complex_descriptor_available) << COMPLEX_DESCRIPTOR_BIT)
            | (u8::from(self.user_descriptor_available) << USER_DESCRIPTOR_BIT);
        bytes.write_with(offset, flags, byte::LE)?;
        bytes.write_with(
            offset,
            self.frequency_bands.0 << FREQUENCY_BAND_SHIFT,
            byte::LE,
        )?;
        bytes.write_with(offset, self.mac_capabilities, byte::LE)?;
        bytes.write_with(offset, self.manufacturer_code, byte::LE)?;
        bytes.write_with(offset, self.maximum_buffer_size, byte::LE)?;
        bytes.write_with(offset, self.maximum_incoming_transfer_size, byte::LE)?;
        bytes.write_with(offset, self.server_mask, byte::LE)?;
        bytes.write_with(offset, self.maximum_outgoing_transfer_size, byte::LE)?;
        bytes.write_with(offset, self.descriptor_capabilities, byte::LE)?;
        Ok(*offset)
    }
}

impl_byte! {
    #[tag(u8)]
    /// Logical type field (2.3.2.3.1): device type of the Zigbee node.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub enum LogicalType {
        Coordinator = 0b000,
        Router = 0b001,
        EndDevice = 0b010,
        #[fallback = true]
        Reserved(u8),
    }
}

impl LogicalType {
    const fn bits(self) -> u8 {
        match self {
            Self::Coordinator => 0b000,
            Self::Router => 0b001,
            Self::EndDevice => 0b010,
            Self::Reserved(bits) => bits,
        }
    }
}

impl Default for LogicalType {
    fn default() -> Self {
        Self::Router
    }
}

impl_byte! {
    /// Frequency band field (2.3.2.3.5): frequency bands supported by the
    /// underlying IEEE 802.15.4 radio(s), one bit per [`FrequencyBandFlag`].
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct FrequencyBands(pub u8);
}

/// A frequency band of [`FrequencyBands`].
#[repr(u8)]
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub enum FrequencyBandFlag {
    /// 868 - 868.6 MHz
    Low = 0,
    /// 902 - 928 MHz
    Mid = 2,
    /// 2400 - 2483.5 MHz
    High = 3,
    /// European FSK sub-GHz bands: (863-876MHz and 915-921MHz)
    EuropeanFSK = 4,
}

impl FrequencyBands {
    /// Whether `flag` is set.
    pub const fn is_set(self, flag: FrequencyBandFlag) -> bool {
        (self.0 & (1 << flag as u8)) != 0
    }
}

impl_byte! {
    /// MAC capability flags field (2.3.2.3.6), as required by the IEEE
    /// 802.15.4-2015 MAC sub-layer.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct MacCapabilities(pub u8);
}

/// A capability of [`MacCapabilities`].
#[repr(u8)]
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub enum MacCapabilityFlag {
    /// Set if this node is capable of becoming a PAN coordinator.
    AlternatePanCoordinator = 0,
    /// Set if this node is a full function device (FFD), unset for a reduced
    /// function device (RFD).
    DeviceType = 1,
    /// Set if the current power source is mains power.
    PowerSource = 2,
    /// Set if the device does not disable its receiver to conserve power
    /// during idle periods.
    ReceiverOnWhenIdle = 3,
    /// Set if the device supports the Zigbee security suite.
    SecurityCapability = 6,
    AllocateAddress = 7,
}

impl MacCapabilities {
    /// Whether `flag` is set.
    pub const fn is_set(self, flag: MacCapabilityFlag) -> bool {
        (self.0 & (1 << flag as u8)) != 0
    }
}

impl_byte! {
    /// Server mask field (2.3.2.3.10): system server capabilities and the
    /// stack compliance revision.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct ServerMask(pub u16);
}

/// A server capability of [`ServerMask`].
#[repr(u8)]
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub enum ServerMaskFlag {
    PrimaryTrustCenter = 0,
    BackupTrustCenter = 1,
    PrimaryBindingTableCache = 2,
    BackupBindingTableCache = 3,
    PrimaryDiscoveryCache = 4,
    BackupDiscoveryCache = 5,
    NetworkManager = 6,
}

impl ServerMask {
    /// Whether `flag` is set.
    pub const fn is_set(self, flag: ServerMaskFlag) -> bool {
        self.0 & (1 << flag as u16) != 0
    }

    /// Stack revision the node complies with.
    pub const fn stack_compliance_revision(self) -> u8 {
        (self.0 >> 9) as u8
    }
}

impl_byte! {
    /// Descriptor capability field (2.3.2.3.12).
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct DescriptorCapabilities(pub u8);
}

/// A capability of [`DescriptorCapabilities`].
#[repr(u8)]
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub enum DescriptorCapabilityFlag {
    ExtendedActiveEndpontListAvailable = 0,
    ExtendedSimpleDescriptorListAvailable = 1,
}

impl DescriptorCapabilities {
    /// Whether `flag` is set.
    pub const fn is_set(self, flag: DescriptorCapabilityFlag) -> bool {
        (self.0 & (1 << flag as u8)) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BYTES: [u8; 13] = [
        0x19, 0x40, 0xC0, 0x2A, 0x00, 0x08, 0xF4, 0x01, 0x09, 0x2C, 0xE8, 0x03, 0x01,
    ];

    #[test]
    fn creating_node_descriptor_should_succeed() {
        let (node_descriptor, len) = NodeDescriptor::try_read(&BYTES, ()).unwrap();

        assert_eq!(len, BYTES.len());
        assert_eq!(node_descriptor.logical_type, LogicalType::Router);
        assert!(node_descriptor.complex_descriptor_available);
        assert!(node_descriptor.user_descriptor_available);
        let bands = node_descriptor.frequency_bands;
        assert!(bands.is_set(FrequencyBandFlag::High));
        assert!(!bands.is_set(FrequencyBandFlag::EuropeanFSK));
        let mac = node_descriptor.mac_capabilities;
        assert!(mac.is_set(MacCapabilityFlag::AllocateAddress));
        assert!(mac.is_set(MacCapabilityFlag::SecurityCapability));
        assert!(!mac.is_set(MacCapabilityFlag::PowerSource));
        assert_eq!(node_descriptor.manufacturer_code, 42);
        assert_eq!(node_descriptor.maximum_buffer_size, 8);
        assert_eq!(node_descriptor.maximum_incoming_transfer_size, 500);
        let server_mask = node_descriptor.server_mask;
        assert!(server_mask.is_set(ServerMaskFlag::PrimaryTrustCenter));
        assert_eq!(server_mask.stack_compliance_revision(), 22);
        assert!(server_mask.is_set(ServerMaskFlag::BackupBindingTableCache));
        assert!(!server_mask.is_set(ServerMaskFlag::NetworkManager));
        assert_eq!(node_descriptor.maximum_outgoing_transfer_size, 1000);
        let capabilities = node_descriptor.descriptor_capabilities;
        assert!(capabilities.is_set(DescriptorCapabilityFlag::ExtendedActiveEndpontListAvailable));
        assert!(
            !capabilities.is_set(DescriptorCapabilityFlag::ExtendedSimpleDescriptorListAvailable)
        );
    }

    #[test]
    fn node_descriptor_round_trips() {
        let (node_descriptor, _) = NodeDescriptor::try_read(&BYTES, ()).unwrap();
        let mut out = [0u8; 13];
        let len = node_descriptor.try_write(&mut out, ()).unwrap();
        assert_eq!(&out[..len], &BYTES);
    }
}
