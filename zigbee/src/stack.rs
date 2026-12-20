//! The runtime object an application spawns its tasks against.

use core::future::Future;
use core::ops::Range;
use core::pin::pin;
use core::task::Poll;
use core::task::ready;

use embedded_hal_async::delay::DelayNs;
use zigbee_base_device_behavior::BaseDeviceBehavior;
use zigbee_base_device_behavior::types::BdbCommissioningStatus;
use zigbee_core::LogicalType;
use zigbee_core::aps::aib;
use zigbee_core::nwk::frame::command::network_status::NetworkStatusCode;
use zigbee_core::nwk::nib;
use zigbee_core::nwk::nlme::KeepaliveMethod;
use zigbee_core::nwk::nlme::NetworkError;
use zigbee_core::nwk::nlme::Nlme;
use zigbee_core::nwk::nlme::management::NlmeJoinConfirm;
use zigbee_core::nwk::nlme::management::NlmeJoinStatus;
use zigbee_core::storage::NoStorage;
use zigbee_core::storage::StorageDriver;
use zigbee_core::zdo::ClusterRequestHandler;
use zigbee_core::zdo::RejoinScan;
use zigbee_core::zdo::ZigbeeDevice;
use zigbee_mac::mlme::Mlme;
use zigbee_mac::radio::RadioDriver;
use zigbee_types::IeeeAddress;
use zigbee_types::ShortAddress;
use zigbee_types::select;

use crate::config::RejoinConfig;
use crate::config::StackConfig;

/// How [`Stack::commission`] got the device onto the network.
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Commissioned {
    /// The device rejoined the network it was already on (BDB 7.1).
    Rejoined(NlmeJoinConfirm),
    /// The device joined and was commissioned from scratch (BDB 8.2).
    Steered(NlmeJoinConfirm),
    /// Neither rejoining nor steering got the device onto a network.
    Failed(NlmeJoinStatus),
}

/// Why [`Stack::run`] returned: the device is off the network and could not
/// get back on by itself.
#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum StackStopped {
    /// Commissioning could not put the device onto a network (BDB 8.2).
    Commissioning(NlmeJoinStatus),
    /// The network was lost and no rejoin got the device back (3.6.10.10).
    Rejoin(NlmeJoinStatus),
    /// A layer below reported an error.
    Error(NetworkError),
}

/// The running stack: the device, its configuration, the cluster handler
/// answering inbound requests, and where state is persisted.
///
/// Build it once, keep it alive for the program (a `StaticCell` does), and
/// spawn [`Self::run`] in a task; every other task borrows the same instance
/// to talk to the network.
pub struct Stack<'d, R: RadioDriver, D, H, S = NoStorage> {
    device: ZigbeeDevice<R, D>,
    delay: D,
    config: StackConfig<'d>,
    handler: H,
    storage: S,
    bdb: BaseDeviceBehavior,
}

impl<'d, R, D, H, S> Stack<'d, R, D, H, S>
where
    R: RadioDriver,
    D: DelayNs + Clone,
    H: ClusterRequestHandler,
    S: StorageDriver,
{
    /// Build the stack on top of a MAC, with `delay` timing everything the
    /// stack waits for.
    ///
    /// The information bases must already be restored (`zigbee_core::storage`),
    /// because the NWK layer reads them here.
    pub fn new(mlme: Mlme<R>, delay: D, config: StackConfig<'d>, handler: H, storage: S) -> Self {
        let device = ZigbeeDevice::new(config.zdo(), Nlme::new(mlme, delay.clone()));
        let bdb = BaseDeviceBehavior::new(config.zdo());
        bdb.set_tc_link_key_exchange(config.device().tc_link_key_exchange);
        apply_config_to_ibs(&config);
        Self {
            device,
            delay,
            config,
            handler,
            storage,
            bdb,
        }
    }

    /// Run the stack: get onto the network, then stay on it.
    ///
    /// Commissions the device first (resume, rejoin, or steer onto the
    /// configured network), then keeps the parent link alive, all while
    /// receiving and dispatching inbound frames and persisting
    /// information-base changes. The application only has to spawn this.
    ///
    /// Returns when the device is off the network and cannot get back on, so
    /// the caller can decide between re-commissioning and a reset; use
    /// [`Self::wait_until_joined`] to learn when the device is on the network
    /// instead of waiting for this.
    pub async fn run(&self) -> StackStopped {
        self.resume().await;
        let mut rx_delay = self.delay.clone();
        let mut main_delay = self.delay.clone();

        // the receive loop has to run during commissioning: it idles until the
        // join completes, then delivers the Trust Center's replies
        let receive = async { self.rx_loop(&mut rx_delay).await };
        let persist = self.storage.run();
        let network = async {
            match self.commission(&mut main_delay).await {
                Ok(Commissioned::Rejoined(_) | Commissioned::Steered(_)) => (),
                Ok(Commissioned::Failed(status)) => {
                    return StackStopped::Commissioning(status);
                }
                Err(e) => return StackStopped::Error(e),
            }

            match self.link_maintenance(&mut main_delay).await {
                Ok(confirm) => StackStopped::Rejoin(confirm.status),
                Err(e) => StackStopped::Error(e),
            }
        };

        drive(network, receive, persist).await
    }
}

/// A configured extended PAN id of zero steers onto any network (BDB 8.2).
const ANY_EXTENDED_PAN_ID: u64 = 0;

/// Whether a remembered network satisfies the configured extended PAN id.
///
/// A configured wildcard accepts whatever network the device is on. Otherwise
/// the identifiers have to agree — including the case where the remembered
/// network carries no identifier at all, which cannot be shown to be the
/// configured one and so does not match.
const fn epid_matches(configured: u64, remembered: u64) -> bool {
    configured == ANY_EXTENDED_PAN_ID || configured == remembered
}

/// How the startup rejoin ended (BDB 7.1 steps 2-5).
enum StartupRejoin {
    /// Back on the remembered network.
    Rejoined(NlmeJoinConfirm),
    /// No network to rejoin.
    NotOnANetwork,
    /// Out of attempts, or none would help.
    GaveUp(NlmeJoinStatus),
}

/// Whether a rejoin that failed with `status` could succeed later.
///
/// An unanswered request, no router heard, or no room for a child all pass
/// once the network is back. Denied access and an invalid request need
/// commissioning instead (3.6.1.4.2).
const fn rejoin_may_succeed_later(status: NlmeJoinStatus) -> bool {
    match status {
        NlmeJoinStatus::MacError
        | NlmeJoinStatus::NotPermitted
        | NlmeJoinStatus::NoNetworks
        | NlmeJoinStatus::PanAtCapacity => true,
        NlmeJoinStatus::Success
        | NlmeJoinStatus::InvalidRequest
        | NlmeJoinStatus::PanAccessDenied => false,
    }
}

fn apply_config_to_ibs(config: &StackConfig<'_>) {
    let nib = nib::get_ref();
    let timeout = u8::from(config.timing().end_device_timeout);
    nib.update_end_device_timeout_default(|value| *value = timeout);
    // a resumed network is rejoined with this capability too, announcing a
    // changed one to the parent (3.4.6.3)
    let capability = config.device().capability_information;
    nib.update_capability_information(|value| *value = capability);

    let aib = aib::get_ref();
    let network = config.network();
    aib.update_use_extended_pan_id(|value| *value = network.extended_pan_id);
    let channel_mask = channel_mask(&network.channels);
    aib.update_channel_mask_list(|list| {
        list.clear();
        let _ = list.push(channel_mask);
    });
    let coordinator = matches!(config.device().logical_type, LogicalType::Coordinator);
    aib.update_designated_coordinator(|value| *value = coordinator);
}

// an IEEE 802.15.4 channel page 0 mask: one bit per channel
fn channel_mask(channels: &Range<u8>) -> u32 {
    channels
        .clone()
        .filter(|&channel| channel < 27)
        .fold(0, |mask, channel| mask | 1 << channel)
}

// the radio link failed rather than the network refusing the device
const fn link_dropped(error: &NetworkError) -> bool {
    matches!(
        error,
        NetworkError::MacError(_) | NetworkError::ParentLinkFailure | NetworkError::NoTransportKey
    )
}

/// The delays of a [`RejoinConfig`], one per retry.
struct Backoff {
    /// Attempts left; `None` is unlimited.
    remaining: Option<u8>,
    backoff_ms: u32,
    max_backoff_ms: u32,
}

impl Backoff {
    fn new(config: &RejoinConfig) -> Self {
        Self {
            // the first attempt is already made
            remaining: config.attempts.map(|attempts| attempts.saturating_sub(1)),
            backoff_ms: config.backoff_ms,
            max_backoff_ms: config.max_backoff_ms,
        }
    }
}

impl Iterator for Backoff {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        match &mut self.remaining {
            Some(0) => return None,
            Some(remaining) => *remaining -= 1,
            None => (),
        }
        let delay_ms = self.backoff_ms.min(self.max_backoff_ms);
        self.backoff_ms = self.backoff_ms.saturating_mul(2).min(self.max_backoff_ms);
        Some(delay_ms)
    }
}

/// Waits out the next backoff, or `false` once the schedule is spent.
async fn wait_before_retry(
    status: NlmeJoinStatus,
    backoff: &mut Backoff,
    delay: &mut impl DelayNs,
) -> bool {
    let Some(backoff_ms) = backoff.next() else {
        return false;
    };
    defmt_or_log::info!(
        "[APP] rejoin failed ({:?}), retrying in {} ms",
        status,
        backoff_ms
    );
    delay.delay_ms(backoff_ms).await;
    true
}

// polls `main` to completion while the background futures keep running
async fn drive<T>(
    main: impl Future<Output = T>,
    background: impl Future<Output = ()>,
    persist: impl Future<Output = ()>,
) -> T {
    let mut main = pin!(main);
    let mut background = pin!(background);
    let mut persist = pin!(persist);
    core::future::poll_fn(move |cx| {
        let _ = background.as_mut().poll(cx);
        let _ = persist.as_mut().poll(cx);
        Poll::Ready(ready!(main.as_mut().poll(cx)))
    })
    .await
}

impl<'d, R, D, H, S> Stack<'d, R, D, H, S>
where
    R: RadioDriver,
    D: DelayNs + Clone,
    H: ClusterRequestHandler,
    S: StorageDriver,
{
    /// The device this stack drives, for everything the application sends and
    /// asks itself (APSDE-SAP, binding, leaving).
    pub fn device(&self) -> &ZigbeeDevice<R, D> {
        &self.device
    }

    /// The configuration this stack runs with.
    pub fn config(&self) -> &StackConfig<'d> {
        &self.config
    }

    /// The BDB commissioning manager, for procedures the stack does not run
    /// itself — network formation, finding & binding, touchlink — and for the
    /// commissioning status (BDB 5.3.1).
    ///
    /// Commissioning procedures are not meant to overlap: do not start one
    /// while [`Self::run`] is commissioning.
    pub fn bdb(&self) -> &BaseDeviceBehavior {
        &self.bdb
    }

    /// Program the radio from the restored information base (3.6.8).
    ///
    /// A device reset while joined keeps its addresses but comes up with an
    /// unconfigured radio; this applies the PAN id, short address and channel
    /// so it can resume where it left off instead of re-commissioning.
    /// [`Self::run`] and [`Self::commission`] do this for you.
    pub async fn resume(&self) -> bool {
        let resuming = self.device.nlme().resume().await;
        if resuming {
            defmt_or_log::info!(
                "[APP] resuming on network: addr={:#06x}",
                nib::get_ref().network_address()
            );
        }
        resuming
    }

    /// Wait until the device is on the network with the network key
    /// installed, so the application can start talking to it.
    pub async fn wait_until_joined(&self) {
        self.device.wait_until_joined().await;
    }

    /// Persist everything before a reset the application knows is coming.
    ///
    /// Call this before a reboot, a deep sleep or a firmware update. The next
    /// boot then resumes anti-replay at the exact frame counters it had
    /// accepted; without it, counters come back quantized and a small window
    /// of already-seen counters is accepted again.
    pub async fn shutdown(&self) {
        self.storage.shutdown().await;
    }

    /// Forget the joined network and persist that, so the next boot
    /// re-commissions instead of resuming.
    pub async fn forget_network(&self) {
        self.device.forget_network();
        self.storage.flush().await;
    }

    /// Bring the device onto its network at startup.
    ///
    /// Runs the BDB initialization procedure first (7.1): a device that is
    /// still on a network rejoins it, keeping its keys, and retries as
    /// [`RejoinConfig`] asks (7.1 step 5). Network steering commissions the
    /// device from scratch (BDB 8.2) only once that is given up.
    ///
    /// A remembered network whose extended PAN id is not the configured one is
    /// forgotten before the rejoin, so changing the configured network takes
    /// effect on the next boot rather than being masked by the persisted
    /// information base. [`Self::run`] does this for you; call it
    /// directly only when driving the stack's loops as separate tasks, and make
    /// sure [`Self::rx_loop`] is already running — it delivers the Trust
    /// Center's replies.
    pub async fn commission(&self, delay: &mut impl DelayNs) -> Result<Commissioned, NetworkError> {
        let on_a_network = self.resume().await;
        let device = &self.device;
        let config = &self.config;
        let bdb = &self.bdb;

        // the information base outlives a firmware update, so a device that
        // joined under an earlier configuration would keep rejoining that
        // network and silently ignore the new one
        let configured_epid = config.network().extended_pan_id.0;
        let remembered_epid = *nib::get_ref().extended_panid();
        if on_a_network && !epid_matches(configured_epid, remembered_epid) {
            defmt_or_log::warn!(
                "[APP] joined network epid={:#018x} is not the configured \
                 {:#018x}, forgetting it and commissioning again",
                remembered_epid,
                configured_epid
            );
            device.forget_network();
        }

        match self.rejoin_at_startup(delay).await? {
            StartupRejoin::Rejoined(confirm) => return Ok(Commissioned::Rejoined(confirm)),
            // not on a network at all
            StartupRejoin::NotOnANetwork => (),
            // NLME-JOIN refuses to re-associate while the old address and keys stand
            StartupRejoin::GaveUp(status) => {
                if !config.rejoin().steer_after_failure {
                    defmt_or_log::warn!(
                        "[APP] rejoin failed ({:?}), keeping the network as configured",
                        status
                    );
                    return Ok(Commissioned::Failed(status));
                }
                defmt_or_log::warn!("[APP] rejoin failed ({:?}), forgetting network", status);
                device.forget_network();
            }
        }

        let network = config.network();
        let confirm = bdb
            .network_steering(
                device,
                delay,
                network.extended_pan_id,
                network.channels.clone(),
                network.scan_duration,
                config.device().capability_information,
            )
            .await?;

        if confirm.status == NlmeJoinStatus::Success {
            Ok(Commissioned::Steered(confirm))
        } else {
            Ok(Commissioned::Failed(confirm.status))
        }
    }

    // BDB 7.1 steps 4-5; the caller decides about the network
    async fn rejoin_at_startup(
        &self,
        delay: &mut impl DelayNs,
    ) -> Result<StartupRejoin, NetworkError> {
        // steps 2-3: nothing to rejoin
        let Some(confirm) = self
            .bdb
            .start_initialization_procedure(&self.device, delay)
            .await?
        else {
            return Ok(StartupRejoin::NotOnANetwork);
        };

        // step 5 leaves the retries to the implementation: they scan, so a
        // network that moved channel or PAN id while the device was off is
        // found again with the keys it already holds
        let confirm = self.retry_rejoin(confirm, delay).await?;
        if confirm.status != NlmeJoinStatus::Success {
            return Ok(StartupRejoin::GaveUp(confirm.status));
        }
        self.bdb
            .set_commissioning_status(BdbCommissioningStatus::Success);
        Ok(StartupRejoin::Rejoined(confirm))
    }

    // 3.6.1.4.2 on the configured schedule
    async fn rejoin_with_retry(
        &self,
        delay: &mut impl DelayNs,
    ) -> Result<NlmeJoinConfirm, NetworkError> {
        let confirm = self.scanning_rejoin().await?;
        self.retry_rejoin(confirm, delay).await
    }

    // retries a failed rejoin until it succeeds, cannot, or the schedule is spent
    async fn retry_rejoin(
        &self,
        mut confirm: NlmeJoinConfirm,
        delay: &mut impl DelayNs,
    ) -> Result<NlmeJoinConfirm, NetworkError> {
        let mut backoff = Backoff::new(self.config.rejoin());
        while confirm.status != NlmeJoinStatus::Success
            && rejoin_may_succeed_later(confirm.status)
            && wait_before_retry(confirm.status, &mut backoff, delay).await
        {
            confirm = self.scanning_rejoin().await?;
        }
        Ok(confirm)
    }

    // a link that drops right after the parent accepted the rejoin fails the
    // follow-up exchanges; that is retried like an unanswered rejoin
    async fn scanning_rejoin(&self) -> Result<NlmeJoinConfirm, NetworkError> {
        let network = self.config.network();
        let result = self
            .device
            .rejoin(
                network.extended_pan_id,
                RejoinScan::Channels {
                    channels: network.channels.clone(),
                    scan_duration: network.scan_duration,
                },
            )
            .await;
        match result {
            Err(e) if link_dropped(&e) => {
                defmt_or_log::warn!("[APP] rejoin did not complete: {:?}", e);
                Ok(NlmeJoinConfirm {
                    status: NlmeJoinStatus::MacError,
                    network_address: ShortAddress(0xffff),
                    extended_pan_id: IeeeAddress(0),
                    channel: 0,
                    enhanced_beacon_type: false,
                    mac_interface_index: 0,
                })
            }
            result => result,
        }
    }

    /// Run the receive/dispatch loop forever.
    ///
    /// Waits for the join to complete before touching the radio, so it can be
    /// started ahead of commissioning. The receive strategy follows the joined
    /// capability (`nwkCapabilityInformation`, 3.4.1.3.1.1): a device with
    /// `rxOnWhenIdle = TRUE` listens for frames directly, while a sleepy end
    /// device polls its parent every `poll_interval_ms`. When the parent tracks
    /// data polls as keepalives, the polls also keep the device in its
    /// neighbor table and are sent at least as often as the negotiated
    /// keepalive interval (3.6.10.3).
    ///
    /// A leave takes the device off the network and parks the loop until it is
    /// back on. [`Self::run`] drives this for you.
    pub async fn rx_loop(&self, delay: &mut impl DelayNs) -> ! {
        let device = &self.device;
        let handler = &self.handler;
        let cfg = self.config.descriptors();
        // a restored network address means the device resumed on a network
        // without a fresh key exchange — release the gate immediately
        if nib::get_ref().network_address() != ShortAddress::default().0 {
            device.mark_rejoined();
        }
        device.wait_until_joined().await;

        if nib::get_ref()
            .capability_information()
            .receiver_on_when_idle()
        {
            defmt_or_log::trace!("[app]: start rx loop (rx on)");
            loop {
                // dispatching a leave closes the gate again, parking the loop
                // until the device has been rejoined or re-commissioned
                device.wait_until_joined().await;
                if let Err(e) = device.receive_and_dispatch(cfg, handler).await {
                    defmt_or_log::debug!("[APP] rx dispatch error: {:?}", e);
                }
            }
        }

        defmt_or_log::trace!("[app]: start rx loop (rx off, polling)");
        loop {
            device.wait_until_joined().await;
            match device.poll_and_dispatch(cfg, handler).await {
                // an acknowledged data poll shows the parent still holds this
                // device in its neighbor table (3.6.10.4)
                Ok(()) => {
                    if device.nlme().keepalive_method() == KeepaliveMethod::MacDataPoll {
                        device.nlme().refresh_parent_timeout();
                    }
                }
                Err(e) => defmt_or_log::debug!("[APP] rx dispatch error: {:?}", e),
            }
            select! {
                () = delay.delay_ms(self.poll_interval_ms()) => {},
                () = device.nlme().wait_poll_request() => {},
            }
        }
    }

    /// Keep the parent link alive and rejoin whenever it is lost.
    ///
    /// Sends the periodic end-device keepalive (3.6.10.3) — for sleepy and
    /// `rxOnWhenIdle` devices alike — and reacts to everything that takes this
    /// device off the network: a failed keepalive, an expired local end-device
    /// timeout (3.6.10.6), a failed parent link reported while sending
    /// (3.6.3.7.1), and a leave asking the device to come back (3.6.1.10.4),
    /// which is acted on as it arrives rather than at the next keepalive.
    /// Recovery is [`ZigbeeDevice::rejoin`], which keeps the keys.
    ///
    /// Returns only when the device is off the network for good.
    /// [`Self::run`] drives this for you.
    pub async fn link_maintenance(
        &self,
        delay: &mut impl DelayNs,
    ) -> Result<NlmeJoinConfirm, NetworkError> {
        let device = &self.device;
        loop {
            let interval = device.nlme().keepalive_interval_ms();
            // a leave cannot wait out this interval: it is a third of the
            // end-device timeout (3.6.10.3), which the default enumeration of
            // 8 makes 256 minutes (Table 3.52)
            let leave_asked_for_rejoin = select! {
                // first, so a leave arriving as the interval runs out still counts
                () = device.wait_rejoin_request() => true,
                () = async {
                    // without a valid timeout only a leave ends the wait
                    match interval {
                        Some(interval) => delay.delay_ms(interval).await,
                        None => core::future::pending().await,
                    }
                } => false,
            };

            // a device told to leave has nothing left to probe
            let (keepalive_failed, parent_link_failed) = if leave_asked_for_rejoin {
                (false, false)
            } else {
                (
                    // the error already covers a drained local end-device timeout
                    self.keepalive().await.is_err(),
                    matches!(
                        device.nlme().take_nwk_status_indication(),
                        Some(indication)
                            if indication.status == NetworkStatusCode::ParentLinkFailure
                    ),
                )
            };
            // the race consumed one request; another may have arrived since
            let rejoin_requested = leave_asked_for_rejoin || device.take_rejoin_request();

            if !(keepalive_failed || parent_link_failed || rejoin_requested) {
                continue;
            }

            defmt_or_log::info!(
                "[APP] parent link lost (keepalive={}, status={}, leave={}), rejoining",
                keepalive_failed,
                parent_link_failed,
                rejoin_requested
            );
            let confirm = self.rejoin_with_retry(delay).await?;
            if confirm.status != NlmeJoinStatus::Success {
                return Ok(confirm);
            }
        }
    }

    // one keepalive per keepalive interval (3.6.10.3); relies on a running
    // rx loop whose polls are the keepalives of a sleepy device. When no
    // keepalive method was negotiated, use MAC data polling as a fallback.
    async fn keepalive(&self) -> Result<(), NetworkError> {
        let device = &self.device;
        let handler = &self.handler;
        let nlme = device.nlme();
        let cfg = self.config.descriptors();
        let interval = nlme.keepalive_interval_ms().unwrap_or(0);
        let rx_on_when_idle = nib::get_ref()
            .capability_information()
            .receiver_on_when_idle();

        defmt_or_log::trace!("[APP] send keepalive, method={:?}", nlme.keepalive_method());

        let result = match nlme.keepalive_method() {
            // every acknowledged rx loop poll restarts the local timeout, so
            // only age it here (3.6.10.6)
            KeepaliveMethod::MacDataPoll if !rx_on_when_idle => {
                if nlme.tick_parent_timeout(interval) {
                    return Err(NetworkError::ParentLinkFailure);
                }
                return Ok(());
            }
            // Use MAC polling when negotiated, or as a fallback when no
            // keepalive method was negotiated. Dispatch any retrieved frame.
            KeepaliveMethod::MacDataPoll | KeepaliveMethod::None => {
                let result = device.poll_and_dispatch(cfg, handler).await;
                if result.is_ok() {
                    nlme.refresh_parent_timeout();
                }
                result
            }
            KeepaliveMethod::TimeoutRequest => nlme.send_timeout_request_keepalive().await,
        };
        let Err(e) = result else {
            return Ok(());
        };

        // 3.6.10.6: an unanswered keepalive drains the local timeout, so a
        // single missed one does not yet count as a lost parent
        defmt_or_log::warn!("[APP] keepalive failed: {:?}", e);
        if nlme.tick_parent_timeout(interval) {
            return Err(NetworkError::ParentLinkFailure);
        }
        Err(e)
    }

    // 3.6.10.3: a poll that doubles as keepalive must not fall behind the
    // negotiated keepalive interval
    fn poll_interval_ms(&self) -> u32 {
        let configured = self.config.timing().poll_interval_ms;
        self.device
            .nlme()
            .negotiated_poll_interval_ms()
            .map_or(configured, |negotiated| configured.min(negotiated))
    }
}

#[cfg(test)]
mod tests {
    use zigbee_mac::mlme::MacError;

    use super::*;

    const NETWORK: u64 = 0x00124b002a9a7166;

    // BDB 8.2: a wildcard takes whatever network the device is on
    #[test]
    fn a_wildcard_configuration_accepts_any_remembered_network() {
        assert!(epid_matches(ANY_EXTENDED_PAN_ID, NETWORK));
        assert!(epid_matches(ANY_EXTENDED_PAN_ID, ANY_EXTENDED_PAN_ID));
    }

    #[test]
    fn a_configured_network_accepts_only_itself() {
        assert!(epid_matches(NETWORK, NETWORK));
        assert!(!epid_matches(NETWORK, 0x00124b002a9a7167));
    }

    // a device joined before the identifier was recorded cannot be shown to be
    // on the configured network, so it is re-commissioned rather than resumed
    #[test]
    fn a_remembered_network_without_an_identifier_does_not_match() {
        assert!(!epid_matches(NETWORK, ANY_EXTENDED_PAN_ID));
    }

    // a link lost after the parent accepted the rejoin must not take the
    // device off the network for good
    #[test]
    fn a_dropped_link_is_retried_but_a_broken_frame_is_not() {
        assert!(link_dropped(&NetworkError::MacError(MacError::NoAck)));
        assert!(link_dropped(&NetworkError::ParentLinkFailure));
        assert!(link_dropped(&NetworkError::NoTransportKey));
        assert!(!link_dropped(&NetworkError::ParseError));
        assert!(!link_dropped(&NetworkError::NotJoined));
    }

    // the configured count includes the attempt that already failed
    #[test]
    fn the_schedule_backs_off_up_to_the_configured_attempts() {
        let config = RejoinConfig {
            attempts: Some(5),
            backoff_ms: 10_000,
            max_backoff_ms: 60_000,
            steer_after_failure: true,
        };
        assert!(Backoff::new(&config).eq([10_000, 20_000, 40_000, 60_000]));
    }

    #[test]
    fn a_single_attempt_never_retries() {
        let config = RejoinConfig {
            attempts: Some(1),
            ..RejoinConfig::default()
        };
        assert_eq!(Backoff::new(&config).next(), None);
        // zero cannot undo the attempt already made
        let config = RejoinConfig {
            attempts: Some(0),
            ..RejoinConfig::default()
        };
        assert_eq!(Backoff::new(&config).next(), None);
    }

    // unlimited attempts settle at the cap
    #[test]
    fn an_unlimited_schedule_settles_at_the_cap() {
        let config = RejoinConfig {
            attempts: None,
            backoff_ms: 10_000,
            max_backoff_ms: 20_000,
            steer_after_failure: true,
        };
        let mut backoff = Backoff::new(&config);
        assert_eq!(backoff.next(), Some(10_000));
        assert!(backoff.take(1_000).all(|delay_ms| delay_ms == 20_000));
    }

    // clamped, not wrapped
    #[test]
    fn a_backoff_over_the_cap_is_clamped() {
        let config = RejoinConfig {
            attempts: Some(3),
            backoff_ms: u32::MAX,
            max_backoff_ms: 60_000,
            steer_after_failure: true,
        };
        assert!(Backoff::new(&config).eq([60_000, 60_000]));
    }

    #[test]
    fn only_a_failure_that_can_pass_is_retried() {
        assert!(rejoin_may_succeed_later(NlmeJoinStatus::MacError));
        assert!(rejoin_may_succeed_later(NlmeJoinStatus::NotPermitted));
        assert!(rejoin_may_succeed_later(NlmeJoinStatus::NoNetworks));
        assert!(rejoin_may_succeed_later(NlmeJoinStatus::PanAtCapacity));
        assert!(!rejoin_may_succeed_later(NlmeJoinStatus::PanAccessDenied));
        assert!(!rejoin_may_succeed_later(NlmeJoinStatus::InvalidRequest));
    }

    #[test]
    fn the_configuration_sets_the_attributes_it_owns() {
        use zigbee_core::CurrentPowerMode;
        use zigbee_core::CurrentPowerSourceLevel;
        use zigbee_core::PowerSource;
        use zigbee_core::apl::descriptors::DeviceDescriptors;
        use zigbee_core::apl::descriptors::node_descriptor::NodeDescriptor;
        use zigbee_core::apl::descriptors::node_power_descriptor::NodePowerDescriptor;
        use zigbee_core::apl::descriptors::node_power_descriptor::PowerSources;
        use zigbee_core::nwk::frame::command::end_device_timeout_request::EndDeviceTimeout;
        use zigbee_core::nwk::nib::CapabilityInformation;
        use zigbee_core::zdo::config::DiscoveryType;
        use zigbee_types::IeeeAddress;

        use crate::DeviceConfig;
        use crate::NetworkConfig;
        use crate::TimingConfig;

        nib::init();
        aib::init();
        // every value differs from the attribute's default, so a missing write
        // shows
        let config = StackConfig::new(
            NetworkConfig {
                extended_pan_id: IeeeAddress(NETWORK),
                channels: 15..21,
                scan_duration: 3,
            },
            DeviceConfig {
                logical_type: LogicalType::Coordinator,
                capability_information: CapabilityInformation(0x8e),
                discovery_type: DiscoveryType::IEEE,
                tc_link_key_exchange: true,
            },
            TimingConfig {
                poll_interval_ms: 1_000,
                end_device_timeout: EndDeviceTimeout::Minutes2,
            },
            DeviceDescriptors {
                node: NodeDescriptor::default(),
                power: NodePowerDescriptor {
                    current_power_mode: CurrentPowerMode::Synchronized,
                    available_power_sources: PowerSources::new(&[PowerSource::ConstantMainPower]),
                    current_power_source: PowerSource::ConstantMainPower,
                    current_power_source_level: CurrentPowerSourceLevel::Full,
                },
                endpoints: &[],
            },
        );

        apply_config_to_ibs(&config);

        let nib = nib::get_ref();
        assert_eq!(*nib.capability_information(), CapabilityInformation(0x8e));
        assert_eq!(
            nib.end_device_timeout_default(),
            u8::from(EndDeviceTimeout::Minutes2)
        );
        let aib = aib::get_ref();
        assert_eq!(*aib.use_extended_pan_id(), IeeeAddress(NETWORK));
        assert_eq!(
            aib.channel_mask_list().as_slice(),
            &[0x001f_8000],
            "channels 15 to 20"
        );
        assert!(aib.designated_coordinator());
    }

    // must outlast a coordinator reboot
    #[test]
    fn the_default_schedule_spans_minutes() {
        let config = RejoinConfig::default();
        let total: u32 = Backoff::new(&config).sum();
        assert!(total >= 120_000, "{total} ms is too short for a reboot");
        assert!(config.steer_after_failure);
    }
}
