//! `esp-radio` backend for the ESP32-C6, -H2 and -C5.
pub use crate::esp::driver::Ieee802154Driver;
pub use crate::esp::driver::RxPending;
use crate::mlme::SoftMac;

mod driver;

/// The [`SoftMac`] over the Espressif radio.
pub type EspMac<'a> = SoftMac<Ieee802154Driver<'a>>;
