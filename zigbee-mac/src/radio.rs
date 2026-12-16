//! The chip-facing half of the MAC: what a radio must do for [`Mlme`] to drive
//! IEEE 802.15.4 on it.
//!
//! What the standard dictates — frame layouts, retry counts, timeouts — lives
//! above this trait in [`Mlme`]. What the silicon dictates lives below it.
//!
//! Both directions carry the PSDU, the frame **without** its 2-byte FCS
//! (7.2.1.8). Radios disagree about the FCS — Espressif's wants a placeholder
//! in the buffer, Nordic's computes and strips it — so each implementation
//! hides its own convention and a length here is always real frame content.
//! Decoding is likewise [`Mlme`]'s job, even where a driver offers parsed
//! frames: it is protocol logic, and worth having in one place.
//!
//! [`Mlme`]: crate::mlme::Mlme
use embedded_hal_async::delay::DelayNs;

use crate::mlme::MacError;

/// Whether a transmission waits for an acknowledgement (7.5.6.4). The radio
/// sends it either way; the 192 µs turnaround is beyond software.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum AckRequest {
    /// Do not wait. A broadcast is never acknowledged (7.2.1.1.2).
    None,
    /// Wait, and let the MAC retransmit if it does not come.
    Expected,
}

/// What a transmission came back with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct TxOutcome {
    /// Always `true` for [`AckRequest::None`], which waits for nothing.
    pub acked: bool,
    /// The acknowledgement's frame-pending bit: the peer holds data for this
    /// device and will release it to a data request (7.5.6.3).
    pub frame_pending: bool,
}

/// What arrived with a received PSDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct RxMeta {
    /// Bytes written, FCS excluded.
    pub len: usize,
    /// Link quality (7.4.1.8), which the NWK layer uses to pick a parent.
    pub lqi: u8,
}

/// An IEEE 802.15.4 radio, as the MAC needs it.
///
/// Implementations own the hardware exclusively and need no locking of their
/// own: [`Mlme`] serialises access behind a fair mutex.
///
/// [`Mlme`]: crate::mlme::Mlme
pub trait RadioDriver {
    /// Carried into [`MacError`] by a backend's `From` impl, or mapped onto
    /// [`MacError::Radio`] by a driver that cannot add a variant.
    type Error: Into<MacError>;

    /// How this platform waits. The MAC needs timeouts — for a poll, a scan
    /// window and the radio lock — but has no business choosing the timer that
    /// serves them, so the driver names one it can already reach. On a chip
    /// HAL built for embassy that is `embassy_time::Delay`; anything
    /// implementing [`DelayNs`] does.
    type Delay: DelayNs + Clone;

    /// A handle to [`Self::Delay`], read once, so the MAC can time out while
    /// the radio itself is locked by somebody else.
    fn delay(&self) -> Self::Delay;

    /// The device's EUI-64, read once. Espressif parts hold one in efuse;
    /// Nordic's FICR holds only a chip id, so such a backend is given one.
    fn ieee_address(&self) -> u64;

    /// A non-cryptographic word, called once to seed the MAC's generator.
    ///
    /// Must differ between boots: a constant restarts the sequence numbers
    /// where they began, and a parent's duplicate filter drops those as stale.
    fn random_u32(&mut self) -> u32;

    /// `phyCurrentChannel` (9.3).
    fn set_channel(&mut self, channel: u8);

    /// `macPANId` (7.4.2) for the address filter; `None` clears it.
    fn set_pan_id(&mut self, pan_id: Option<u16>);

    /// `macShortAddress` (7.4.2); `None` is the state before a parent assigns
    /// one.
    fn set_short_address(&mut self, address: Option<u16>);

    /// `macPromiscuousMode` (7.4.2): pass every frame up unfiltered.
    fn set_promiscuous(&mut self, on: bool);

    /// `macRxOnWhenIdle` (7.4.2).
    fn set_rx_when_idle(&mut self, on: bool);

    /// Sleep, so a battery-powered device is not left listening.
    fn sleep(&mut self);

    /// Transmit one PSDU and report what came back.
    ///
    /// Performs CSMA-CA and, for [`AckRequest::Expected`], waits for the
    /// acknowledgement — but does **not** retransmit: `aMaxFrameRetries` is the
    /// MAC's to count. A lost acknowledgement is `acked: false`, not an error,
    /// since the frame did go out.
    async fn transmit(&mut self, psdu: &[u8], ack: AckRequest) -> Result<TxOutcome, Self::Error>;

    /// Wait for the next PSDU the filter accepts and copy it into `buf`,
    /// truncating to what fits.
    ///
    /// Must be **cancellation-safe**: the MAC races this against a timeout and
    /// drops the future when the timeout wins, so a frame arriving in that
    /// instant has to survive to the next call.
    async fn receive(&mut self, buf: &mut [u8]) -> Result<RxMeta, Self::Error>;
}
