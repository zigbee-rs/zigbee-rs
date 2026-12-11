//! Zigbee Descriptors
//!
//! See Section 2.3.2
//!
//! Zigbee devices describe themselves using descriptor data structures.
//! There are five descriptors: node, node power, simple, complex, and user.

pub mod node_descriptor;
pub mod node_power_descriptor;
pub mod simple_descriptor;
pub mod user_descriptor;

use node_descriptor::NodeDescriptor;
use node_power_descriptor::NodePowerDescriptor;
use simple_descriptor::SimpleDescriptor;

/// The descriptors this device advertises to the network.
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct DeviceDescriptors<'a> {
    /// The node descriptor.
    pub node: NodeDescriptor,
    /// The node power descriptor.
    pub power: NodePowerDescriptor,
    /// One simple descriptor per active endpoint.
    pub endpoints: &'a [SimpleDescriptor<'a>],
}

impl<'a> DeviceDescriptors<'a> {
    /// The simple descriptor of `endpoint`, if it is active.
    pub fn simple_descriptor(&self, endpoint: u8) -> Option<&'a SimpleDescriptor<'a>> {
        self.endpoints.iter().find(|e| e.endpoint == endpoint)
    }
}
