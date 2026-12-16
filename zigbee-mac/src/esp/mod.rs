//! `esp-radio` backend for the ESP32-C6, -H2 and -C5.
//!
//! These parts carry an 802.15.4 MAC in silicon, so the
//! [`RadioDriver`](crate::radio::RadioDriver) is thin: it configures the
//! hardware filter and moves PSDUs in and out of the hardware queue.
pub use crate::esp::driver::Ieee802154Driver;
use crate::mlme::Mlme;

mod driver;

/// The MAC as built on an Espressif part:
/// `EspMlme::new(Ieee802154Driver::new(ieee802154, Config::default()))`.
pub type EspMlme<'a> = Mlme<Ieee802154Driver<'a>>;
