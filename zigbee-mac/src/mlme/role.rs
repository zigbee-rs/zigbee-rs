//! The role a [`SoftMac`] serves, chosen by its type.
use ieee802154::mac::Frame;
use ieee802154::mac::Header;

use super::DataIndication;
use super::MacError;
use super::SoftMac;
use super::State;
use crate::radio::Radio;

/// The device role of a [`SoftMac`]: [`EndDevice`] or
/// [`Parent`](super::Parent).
// sealed: nothing outside the crate can implement it, so `State` never leaves it
#[allow(private_interfaces)]
pub trait Role<R: Radio>: Sized + sealed::Sealed {
    #[doc(hidden)]
    type Shared: Default;

    #[doc(hidden)]
    fn note_command(_state: &mut State<R, Self>, _frame: &Frame<'_>) {}

    #[doc(hidden)]
    fn accepts_without_destination(_state: &State<R, Self>, _header: &Header) -> bool {
        false
    }

    #[doc(hidden)]
    async fn receive_data(
        mac: &SoftMac<R, Self>,
        buf: &mut [u8],
    ) -> Result<DataIndication, MacError> {
        mac.receive_data(buf).await
    }
}

/// An end device: the primitives of [`Mac`](super::Mac) and nothing more.
pub struct EndDevice;

impl sealed::Sealed for EndDevice {}

impl<R: Radio> Role<R> for EndDevice {
    type Shared = ();
}

pub(super) mod sealed {
    pub trait Sealed {}
}
