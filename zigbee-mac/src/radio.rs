//! The radio interface the [`SoftMac`] drives.
//!
//! PSDUs are passed without their FCS (7.2.1.8).
//!
//! [`SoftMac`]: crate::mlme::SoftMac
use embedded_hal_async::delay::DelayNs;
#[cfg(feature = "parent")]
use ieee802154::mac::Address;

use crate::mlme::MacError;

/// Whether a transmission waits for an acknowledgement (7.5.6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum AckRequest {
    /// Do not wait, e.g. for a broadcast (7.2.1.1.2).
    None,
    /// Wait for an acknowledgement.
    Expected,
}

/// The result of a transmission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct TxOutcome {
    /// Always `true` for [`AckRequest::None`], which waits for nothing.
    pub acked: bool,
    /// The acknowledgement's frame pending bit (7.5.6.3).
    pub frame_pending: bool,
}

/// Metadata of a received PSDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct RxMeta {
    /// Bytes written, FCS excluded.
    pub len: usize,
    /// Link quality (7.4.1.8).
    pub lqi: u8,
}

/// Link quality (7.4.1.8) for a received power in dBm, linear from 0 at
/// -80 dBm to 255 at -30 dBm.
pub fn rssi_to_lqi(rssi: i8) -> u8 {
    const FLOOR_DBM: i16 = -80;
    const CEILING_DBM: i16 = -30;

    let rssi = i16::from(rssi);
    if rssi <= FLOOR_DBM {
        return 0;
    }
    if rssi > CEILING_DBM {
        return u8::MAX;
    }
    ((rssi - FLOOR_DBM) * i16::from(u8::MAX) / (CEILING_DBM - FLOOR_DBM)) as u8
}

/// The radio's complete configuration, applied as a whole.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct RadioConfig {
    /// `phyCurrentChannel` (6.1.2).
    pub channel: u8,
    /// `macPANId` (7.4.2); `None` accepts any PAN.
    pub pan_id: Option<u16>,
    /// `macShortAddress` (7.4.2); `None` while unassigned.
    pub short_address: Option<u16>,
    /// `macPromiscuousMode` (7.4.2).
    pub promiscuous: bool,
    /// `macRxOnWhenIdle` (7.4.2); `false` lets the radio sleep between
    /// transmissions.
    pub rx_on_when_idle: bool,
    /// This device is the PAN coordinator, so it also accepts frames from its
    /// PAN that carry no destination address (7.5.6.2).
    #[cfg(feature = "parent")]
    pub pan_coordinator: bool,
}

impl Default for RadioConfig {
    fn default() -> Self {
        Self {
            channel: 11,
            pan_id: None,
            short_address: None,
            promiscuous: false,
            rx_on_when_idle: false,
            #[cfg(feature = "parent")]
            pan_coordinator: false,
        }
    }
}

/// Waits for inbound frames without touching the radio.
///
/// Several tasks may wait at once.
pub trait RxWaiter {
    /// Resolves while the radio holds frames [`Radio::try_receive`] has
    /// not yet taken.
    ///
    /// A spurious wake is allowed: the caller re-checks the queue with
    /// [`Radio::try_receive`] either way.
    async fn wait(&self);
}

/// A source of random numbers that works independently of the radio.
pub trait RandomSource {
    /// A random `u32`, not necessarily cryptographic.
    fn random_u32(&self) -> u32;
}

/// An IEEE 802.15.4 radio.
///
/// Implementations need no locking; [`SoftMac`] serialises access.
///
/// [`SoftMac`]: crate::mlme::SoftMac
pub trait Radio {
    /// The driver's error, convertible into [`MacError`].
    type Error: Into<MacError>;

    /// The platform delay the MAC uses for its timeouts.
    type Delay: DelayNs + Clone;

    /// Waits for received frames.
    type RxWaiter: RxWaiter;

    /// The random number source.
    type Random: RandomSource;

    /// Returns a [`Self::Delay`]; called once.
    fn delay(&self) -> Self::Delay;

    /// Returns a [`Self::RxWaiter`]; called once.
    fn rx_waiter(&self) -> Self::RxWaiter;

    /// Returns a [`Self::Random`]; called once.
    fn random(&self) -> Self::Random;

    /// The device's EUI-64.
    fn ieee_address(&self) -> u64;

    /// Applies `config` in full, putting the radio to sleep when it is not
    /// to receive while idle.
    ///
    /// The radio must acknowledge received frames that request it, and filter
    /// inbound frames on `pan_id` and `short_address` unless `promiscuous` is
    /// set: an acknowledgement sent for another device cannot be taken back.
    fn configure(&mut self, config: &RadioConfig);

    /// Transmits one PSDU with CSMA-CA, without retransmitting.
    ///
    /// A missing acknowledgement is `acked: false`, not an error.
    async fn transmit(&mut self, psdu: &[u8], ack: AckRequest) -> Result<TxOutcome, Self::Error>;

    /// Takes an already received PSDU into `buf`, truncating to fit, and
    /// returns `None` once none is left. Does not wait.
    ///
    /// Must not touch the hardware unless the radio reported a frame, as that
    /// can abort a frame being received.
    fn try_receive(&mut self, buf: &mut [u8]) -> Result<Option<RxMeta>, Self::Error>;

    /// Receives the next PSDU into `buf`, truncating to fit.
    ///
    /// Cancellation-safe: dropping the future leaves the frame queued.
    async fn receive(&mut self, buf: &mut [u8]) -> Result<RxMeta, Self::Error> {
        let waiter = self.rx_waiter();
        loop {
            if let Some(meta) = self.try_receive(buf)? {
                return Ok(meta);
            }
            waiter.wait().await;
        }
    }
}

/// A radio that can serve as a parent to devices that poll it (7.5.6.3).
#[cfg(feature = "parent")]
pub trait ParentRadio: Radio {
    /// Sets whether the acknowledgement to a data request from `device`
    /// announces pending data; `false` if the radio has no room for another
    /// device.
    fn set_frame_pending(&mut self, device: DeviceAddress, pending: bool) -> bool;

    /// A monotonic clock in microseconds.
    fn now_us(&self) -> u64;
}

/// A device address without its PAN identifier.
#[cfg(feature = "parent")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum DeviceAddress {
    /// A 16-bit short address.
    Short(u16),
    /// A 64-bit extended address.
    Extended(u64),
}

#[cfg(feature = "parent")]
impl From<Address> for DeviceAddress {
    fn from(address: Address) -> Self {
        match address {
            Address::Short(_, short) => Self::Short(short.0),
            Address::Extended(_, extended) => Self::Extended(extended.0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lqi_is_linear_between_the_floor_and_the_ceiling() {
        assert_eq!(rssi_to_lqi(i8::MIN), 0);
        assert_eq!(rssi_to_lqi(-80), 0);
        assert_eq!(rssi_to_lqi(-55), 127);
        assert_eq!(rssi_to_lqi(-30), u8::MAX);
        assert_eq!(rssi_to_lqi(i8::MAX), u8::MAX);
        assert!(
            (i8::MIN..i8::MAX).all(|rssi| rssi_to_lqi(rssi) <= rssi_to_lqi(rssi + 1)),
            "a stronger signal never reports a worse link"
        );
    }
}
