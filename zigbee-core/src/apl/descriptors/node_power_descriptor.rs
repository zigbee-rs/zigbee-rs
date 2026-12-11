//! Node Power Descriptor
//!
//! See Section 2.3.2.4
//!
//! The node power descriptor gives a dynamic indication of the power status of
//! the node and is mandatory for each node. There shall be only one node power
//! descriptor in a node.

use byte::BytesExt;
use byte::TryRead;
use byte::TryWrite;
use zigbee_macros::impl_byte;

// every node power descriptor field is 4 bits wide
const NIBBLE: u8 = 0b1111;

/// The node power descriptor (2.3.2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct NodePowerDescriptor {
    /// Sleep/power-saving mode.
    pub current_power_mode: CurrentPowerMode,
    /// The power sources present on the node.
    pub available_power_sources: PowerSources,
    /// The source currently in use.
    pub current_power_source: PowerSource,
    /// Charge level of that source.
    pub current_power_source_level: CurrentPowerSourceLevel,
}

impl<C: Default> TryRead<'_, C> for NodePowerDescriptor {
    fn try_read(bytes: &[u8], _: C) -> byte::Result<(Self, usize)> {
        let offset = &mut 0;
        let modes: u8 = bytes.read_with(offset, byte::LE)?;
        let source: u8 = bytes.read_with(offset, byte::LE)?;
        let descriptor = Self {
            current_power_mode: CurrentPowerMode::try_read(&[modes & NIBBLE], ())?.0,
            available_power_sources: PowerSources(modes >> 4),
            current_power_source: PowerSource::try_read(&[source & NIBBLE], ())?.0,
            current_power_source_level: CurrentPowerSourceLevel::try_read(&[source >> 4], ())?.0,
        };

        if let PowerSource::Reserved(_) = descriptor.current_power_source {
            return Err(byte::Error::BadInput {
                err: "CurrentPowerSourceNotAvailable: No curent power source set",
            });
        }
        if !descriptor
            .available_power_sources
            .supports(descriptor.current_power_source)
        {
            return Err(byte::Error::BadInput {
                err: "CurrentPowerSourceNotAvailable: Current power source not in available power sources",
            });
        }
        Ok((descriptor, *offset))
    }
}

impl<C: Default> TryWrite<C> for NodePowerDescriptor {
    // each octet holds the earlier-transmitted field in its low nibble
    fn try_write(self, bytes: &mut [u8], _: C) -> byte::Result<usize> {
        let offset = &mut 0;
        bytes.write_with(
            offset,
            self.current_power_mode.bits() | (self.available_power_sources.0 << 4),
            byte::LE,
        )?;
        bytes.write_with(
            offset,
            self.current_power_source.bits() | (self.current_power_source_level.bits() << 4),
            byte::LE,
        )?;
        Ok(*offset)
    }
}

impl_byte! {
    #[tag(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    /// Current power mode field (2.3.2.4.1).
    pub enum CurrentPowerMode {
        /// Synchronized with the receiver-on-when-idle subfield of the node descriptor.
        Synchronized = 0b0000,
        /// Comes on periodically as defined by the node power descriptor.
        Periodically = 0b0001,
        /// Comes on when stimulated, e.g. by a user pressing a button.
        Stimulated = 0b0010,
        #[fallback = true]
        Reserved(u8),
    }
}

impl CurrentPowerMode {
    /// The 4-bit field value.
    pub const fn bits(self) -> u8 {
        match self {
            Self::Synchronized => 0b0000,
            Self::Periodically => 0b0001,
            Self::Stimulated => 0b0010,
            Self::Reserved(bits) => bits & NIBBLE,
        }
    }
}

impl_byte! {
    #[tag(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    /// A power source of the node, as its bit in the available power sources
    /// (2.3.2.4.2) and current power source (2.3.2.4.3) fields, which share a
    /// bit assignment.
    pub enum PowerSource {
        ConstantMainPower = 0b0001,
        RechargeableBattery = 0b0010,
        DisposableBattery = 0b0100,
        #[fallback = true]
        Reserved(u8),
    }
}

impl PowerSource {
    /// The 4-bit field value with this source's bit set.
    pub const fn bits(self) -> u8 {
        match self {
            Self::ConstantMainPower => 0b0001,
            Self::RechargeableBattery => 0b0010,
            Self::DisposableBattery => 0b0100,
            Self::Reserved(bits) => bits & NIBBLE,
        }
    }
}

/// Available power sources field (2.3.2.4.2): the set of [`PowerSource`]s
/// present on the node.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct PowerSources(u8);

impl PowerSources {
    /// The set of `sources`.
    pub const fn new(sources: &[PowerSource]) -> Self {
        let mut bits = 0;
        let mut i = 0;
        while i < sources.len() {
            bits |= sources[i].bits();
            i += 1;
        }
        Self(bits)
    }

    /// Whether `source` is in the set.
    pub const fn supports(self, source: PowerSource) -> bool {
        self.0 & source.bits() != 0
    }
}

impl_byte! {
    #[tag(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    /// Current power source level field (2.3.2.4.4).
    pub enum CurrentPowerSourceLevel {
        Critical = 0b0000,
        OneThird = 0b0100,
        TwoThirds = 0b1000,
        Full = 0b1100,
        #[fallback = true]
        Reserved(u8),
    }
}

impl CurrentPowerSourceLevel {
    /// The 4-bit field value.
    pub const fn bits(self) -> u8 {
        match self {
            Self::Critical => 0b0000,
            Self::OneThird => 0b0100,
            Self::TwoThirds => 0b1000,
            Self::Full => 0b1100,
            Self::Reserved(bits) => bits & NIBBLE,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creating_node_power_descriptor_should_succeed() {
        let bytes: [u8; 2] = [0x50, 0x84];

        let node_power_descriptor = NodePowerDescriptor::try_read(&bytes, ()).unwrap().0;

        assert_eq!(
            node_power_descriptor.current_power_mode,
            CurrentPowerMode::Synchronized
        );
        let available = node_power_descriptor.available_power_sources;
        assert!(available.supports(PowerSource::DisposableBattery));
        assert!(available.supports(PowerSource::ConstantMainPower));
        assert!(!available.supports(PowerSource::RechargeableBattery));
        assert_eq!(
            node_power_descriptor.current_power_source,
            PowerSource::DisposableBattery
        );
        assert_eq!(
            node_power_descriptor.current_power_source_level,
            CurrentPowerSourceLevel::TwoThirds
        );

        let mut out = [0u8; 2];
        node_power_descriptor.try_write(&mut out, ()).unwrap();
        assert_eq!(out, bytes);
    }

    #[test]
    fn creating_node_power_descriptor_should_fail() {
        let bytes: [u8; 2] = [0x50, 0x82];

        let node_power_descriptor = NodePowerDescriptor::try_read(&bytes, ());
        assert_eq!(
            node_power_descriptor.unwrap_err(),
            byte::Error::BadInput {
                err: "CurrentPowerSourceNotAvailable: Current power source not in available power sources",
            },
        );
    }
}
