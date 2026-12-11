//! Simple Descriptor
//!
//! See Section 2.3.2.5
//!
//! The simple descriptor contains information specific to each endpoint
//! contained in this node. The simple descriptor is  mandatory for each
//! endpoint present in the node.

use byte::BytesExt;
use byte::TryRead;
use byte::TryWrite;
use zigbee_macros::impl_byte;

const CLUSTER_ID_SIZE: usize = 2;

impl_byte! {
    /// The simple descriptor of one endpoint (2.3.2.5).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[cfg_attr(feature = "defmt", derive(defmt::Format))]
    pub struct SimpleDescriptor<'a> {
        /// Endpoint within the node.
        pub endpoint: u8,
        /// Application profile supported on the endpoint.
        pub profile_id: u16,
        /// Device description supported on the endpoint.
        pub device_id: u16,
        /// Version of the device description.
        pub device_version: u8,
        /// Input (server) clusters supported on the endpoint.
        pub input_clusters: ClusterList<'a>,
        /// Output (client) clusters supported on the endpoint.
        pub output_clusters: ClusterList<'a>,
    }
}

impl SimpleDescriptor<'_> {
    /// Serialized length in octets.
    pub fn size(&self) -> usize {
        // endpoint, profile, device id, version
        6 + self.input_clusters.size() + self.output_clusters.size()
    }
}

/// A cluster count followed by that many cluster identifiers, as carried by
/// simple descriptors and Match_Desc_req (2.3.2.5.6-2.3.2.5.9).
#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ClusterList<'a>(Clusters<'a>);

#[derive(Debug, Clone, Copy)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
enum Clusters<'a> {
    Ids(&'a [u16]),
    // little-endian identifiers as received
    Encoded(&'a [u8]),
}

impl<'a> ClusterList<'a> {
    /// The list of `ids`.
    pub const fn new(ids: &'a [u16]) -> Self {
        Self(Clusters::Ids(ids))
    }

    /// Number of clusters.
    pub const fn len(&self) -> usize {
        match self.0 {
            Clusters::Ids(ids) => ids.len(),
            Clusters::Encoded(bytes) => bytes.len() / CLUSTER_ID_SIZE,
        }
    }

    /// Whether the list is empty.
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The cluster identifiers.
    pub fn iter(&self) -> impl Iterator<Item = u16> + '_ {
        (0..self.len()).filter_map(|i| self.get(i))
    }

    /// Whether `cluster_id` is in the list.
    pub fn contains(&self, cluster_id: u16) -> bool {
        self.iter().any(|id| id == cluster_id)
    }

    fn get(&self, index: usize) -> Option<u16> {
        match self.0 {
            Clusters::Ids(ids) => ids.get(index).copied(),
            Clusters::Encoded(bytes) => bytes
                .as_chunks::<CLUSTER_ID_SIZE>()
                .0
                .get(index)
                .copied()
                .map(u16::from_le_bytes),
        }
    }

    fn size(&self) -> usize {
        1 + self.len() * CLUSTER_ID_SIZE
    }
}

impl PartialEq for ClusterList<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

impl Eq for ClusterList<'_> {}

impl<'a, C: Default> TryRead<'a, C> for ClusterList<'a> {
    fn try_read(bytes: &'a [u8], _: C) -> byte::Result<(Self, usize)> {
        let offset = &mut 0;
        let count: u8 = bytes.read_with(offset, byte::LE)?;
        let ids: &[u8] = bytes.read_with(
            offset,
            byte::ctx::Bytes::Len(usize::from(count) * CLUSTER_ID_SIZE),
        )?;
        Ok((Self(Clusters::Encoded(ids)), *offset))
    }
}

impl<C: Default> TryWrite<C> for ClusterList<'_> {
    fn try_write(self, bytes: &mut [u8], _: C) -> byte::Result<usize> {
        let offset = &mut 0;
        let count = u8::try_from(self.len()).map_err(|_| byte::Error::BadInput {
            err: "more than 255 clusters",
        })?;
        bytes.write_with(offset, count, byte::LE)?;
        for id in self.iter() {
            bytes.write_with(offset, id, byte::LE)?;
        }
        Ok(*offset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BYTES: [u8; 15] = [
        0x2A, // endpoint
        0x7B, 0x00, // profile id
        0xC8, 0x01, // device id
        0x05, // device version
        0x02, 0x00, 0x00, 0x02, 0x04, // input count + clusters
        0x01, 0x19, 0x00, // output count + clusters
        0xFF, // trailing byte not part of the descriptor
    ];

    #[test]
    fn simple_descriptor_round_trips() {
        let (descriptor, len) = SimpleDescriptor::try_read(&BYTES, ()).unwrap();

        assert_eq!(len, 14);
        assert_eq!(descriptor.size(), 14);
        assert_eq!(descriptor.endpoint, 42);
        assert_eq!(descriptor.profile_id, 123);
        assert_eq!(descriptor.device_id, 456);
        assert_eq!(descriptor.device_version, 5);
        assert_eq!(
            descriptor.input_clusters,
            ClusterList::new(&[0x0000, 0x0402])
        );
        assert_eq!(descriptor.output_clusters, ClusterList::new(&[0x0019]));

        let configured = SimpleDescriptor {
            input_clusters: ClusterList::new(&[0x0000, 0x0402]),
            output_clusters: ClusterList::new(&[0x0019]),
            ..descriptor
        };
        let mut out = [0u8; 14];
        assert_eq!(configured.try_write(&mut out, ()).unwrap(), 14);
        assert_eq!(out, BYTES[..14]);
    }

    #[test]
    fn a_cluster_count_past_the_end_is_rejected() {
        assert!(ClusterList::try_read(&[0x02, 0x00, 0x00, 0x02], ()).is_err());
    }
}
