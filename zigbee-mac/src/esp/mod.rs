use alloc::vec::Vec;
use core::pin::pin;

use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex;
use embassy_time::Timer;
use esp_radio::ieee802154::Config;
use esp_radio::ieee802154::Frame;
use esp_radio::ieee802154::Ieee802154;
use esp_radio::ieee802154::ReceivedFrame;
use ieee802154::mac::Address;
use ieee802154::mac::FrameContent;
use ieee802154::mac::PanId;
use ieee802154::mac::command::CapabilityInformation;
use ieee802154::mac::command::Command;
use zigbee_types::select;

use crate::esp::driver::Ieee802154Driver;
use crate::esp::fair_mutex::FairMutex;
use crate::esp::fair_mutex::FairMutexGuard;
use crate::frame;
use crate::mlme::A_MAX_FRAME_RESPONSE_TIME;
use crate::mlme::A_MAX_FRAME_RETRIES;
use crate::mlme::A_RESPONSE_WAIT_TIME;
use crate::mlme::AssociationResponse;
use crate::mlme::MAX_IEEE802154_CHANNELS;
use crate::mlme::MacConfig;
use crate::mlme::MacError;
use crate::mlme::Mlme;
use crate::mlme::PanDescriptor;
use crate::mlme::PanDescriptorList;
use crate::mlme::ScanResult;
use crate::mlme::ScanType;

mod driver;
mod fair_mutex;

// higher-layer retries of the whole association handshake; aMaxFrameRetries
// ack-retransmission already covers a lost request or poll, this is a safety
// net for a parent that accepts the request but is slow to respond
const ASSOCIATE_REQUEST_RETRIES: u8 = 3;

// number of times the association response is polled per request attempt
const ASSOCIATE_POLL_RETRIES: u8 = 5;

const RADIO_LOCK_TIMEOUT_MS: u64 = 5_000;

/// `esp-radio` [`Mlme`] implementation
///
/// The radio is a single shared resource: the inner state is held behind an
/// async mutex so the trait's `&self` methods can be driven concurrently from a
/// receive task and a transmit path. The extended address is cached so it can
/// be read without locking.
pub struct EspMlme<'a> {
    inner: FairMutex<CriticalSectionRawMutex, EspMlmeInner<'a>>,
    ieee_address: u64,
}

impl<'a> EspMlme<'a> {
    pub fn new(ieee802154: Ieee802154<'a>, config: Config) -> Self {
        // seed the MAC seq number randomly (7.2.1.2): a fixed start re-uses low
        // numbers each reboot, which a parent's duplicate filter drops as stale
        let inner = EspMlmeInner {
            driver: Ieee802154Driver::new(ieee802154, config),
            seq: frame::SeqNumber::new((esp_hal::rng::Rng::new().random() & 0xff) as u8),
        };
        let ieee_address = inner.driver.ieee_address().0;
        Self {
            inner: FairMutex::new(inner),
            ieee_address,
        }
    }

    /// The device's IEEE 802.15.4 extended (EUI-64) address.
    pub fn ieee_address(&self) -> u64 {
        self.ieee_address
    }

    async fn lock(
        &self,
    ) -> Result<FairMutexGuard<'_, CriticalSectionRawMutex, EspMlmeInner<'a>>, MacError> {
        select! {
            () = Timer::after_millis(RADIO_LOCK_TIMEOUT_MS) => Err(MacError::RadioLockTimeout),
            guard = self.inner.lock() => guard.map_err(|_| {
                defmt_or_log::warn!("[MAC] radio lock queue full");
                MacError::RadioLockQueueFull
            }),
        }
    }

    async fn receive_data(&self, buf: &mut [u8]) -> Result<(usize, u8), MacError> {
        loop {
            // drain under a brief lock, then idle-wait lock-free so a
            // concurrent transmit can acquire the radio while we
            // wait for the next frame
            {
                let mut inner = self.lock().await?;
                if let Some(received) = inner.try_drain(buf)? {
                    return Ok(received);
                }
            }
            driver::wait_rx_signal().await;
        }
    }
}

struct EspMlmeInner<'a> {
    driver: Ieee802154Driver<'a>,
    seq: frame::SeqNumber,
}

impl EspMlmeInner<'_> {
    // retransmits up to aMaxFrameRetries times if unacknowledged (IEEE 802.15.4
    // 7.5.6.4); returns MacError::NoAck if every attempt goes unacknowledged
    async fn transmit_acked(&mut self, frame: &[u8]) -> Result<(), MacError> {
        for _ in 0..=A_MAX_FRAME_RETRIES {
            match self.driver.transmit(frame).await {
                Ok(()) if self.driver.last_tx_acked() => return Ok(()),
                Ok(()) => {}
                // no ack / channel busy: retransmit (7.5.6.4)
                Err(MacError::TxFailed) => {}
                // a lost radio interrupt: retry rather than wedge the caller
                Err(MacError::TxTimeout) => defmt_or_log::warn!("[MLME] tx-done timeout, retrying"),
                Err(e) => return Err(e),
            }
        }
        Err(MacError::NoAck)
    }

    fn flush(&mut self) {
        while self.driver.poll_received().is_some() {}
    }

    fn poll_frame(&mut self) -> Option<Result<ReceivedFrame, MacError>> {
        self.driver
            .poll_received()
            .map(|r| r.map_err(MacError::RadioError))
    }

    async fn next_frame(&mut self) -> Result<ReceivedFrame, MacError> {
        loop {
            // wait for a fully-received frame before draining: draining
            // re-issues RxStart and aborts a frame still on the air
            // (dropped a fast ~2ms indirect response). signal is
            // level-held, so drain until empty then reset
            self.driver.wait_rx_available().await;
            if let Some(result) = self.poll_frame() {
                return result;
            }
            self.driver.reset_rx_signal();
        }
    }

    fn try_drain(&mut self, buf: &mut [u8]) -> Result<Option<(usize, u8)>, MacError> {
        while let Some(result) = self.poll_frame() {
            let received = result?;
            if let Some(received) = frame::copy_data_payload(
                &received.frame.content,
                &received.frame.payload,
                received.lqi,
                buf,
            ) {
                return Ok(Some(received));
            }
        }
        Ok(None)
    }

    async fn scan_channel_active(
        &mut self,
        channel: u8,
        duration: u8,
    ) -> Result<Option<PanDescriptorList>, MacError> {
        self.flush();
        self.driver.update_driver_config(|config| {
            config.promiscuous = false;
            config.channel = channel;
        });
        self.driver.start_receive();

        let (request, len) = frame::beacon_request(self.seq.next());
        if let Err(e) = self.driver.transmit(&request[..len]).await {
            defmt_or_log::error!(
                "[MLME-SCAN]: error transmitting beacon: {:?}",
                defmt_or_log::Debug2Format(&e)
            );
        }

        defmt_or_log::debug!(
            "[MLME-SCAN] sent beacon frame to channel {}, waiting for messages...",
            channel
        );

        let delay_us: u64 = frame::scan_duration_max_us(duration).into();
        defmt_or_log::debug!("[MLME-SCAN] waiting for response for {}us", delay_us);

        let mut pds = Vec::new();
        let mut deadline = pin!(Timer::after_micros(delay_us));

        loop {
            select! {
                () = deadline.as_mut() => break,
                frame = self.next_frame() => {
                    if let Some(pd) = frame.ok().as_ref().and_then(Self::parse_beacon) {
                        pds.push(pd);
                    }
                },
            }
        }

        Ok(Some(pds))
    }

    fn parse_beacon(received: &ReceivedFrame) -> Option<PanDescriptor> {
        let Frame {
            header,
            content: FrameContent::Beacon(beacon),
            payload,
            ..
        } = &received.frame
        else {
            defmt_or_log::debug!(
                "[MLME-SCAN] received non-beacon frame: {:?}",
                defmt_or_log::Debug2Format(&received.frame.header.frame_type)
            );
            return None;
        };
        frame::pan_descriptor(header, beacon, payload, received.channel, received.lqi)
    }

    // listens up to timeout_us for a MAC association response, draining and
    // discarding any other frame. does not flush, so a response already
    // queued (a parent that sent it directly) is not lost
    async fn recv_association_response(
        &mut self,
        timeout_us: u64,
    ) -> Result<Option<AssociationResponse>, MacError> {
        // wait ~4ms before each drain (> a frame's ~0.8ms air time): draining
        // mid-reception re-issues RxStart and aborts the frame. time-based, not
        // signal-based: the RX signal may not fire even when the frame is
        // queued. no logging in the loop — the UART critical section
        // stalls the RX ISR
        let timeout = Timer::after_micros(timeout_us);
        let receive = async {
            loop {
                Timer::after_micros(4000).await;
                while let Some(result) = self.poll_frame() {
                    if let ReceivedFrame {
                        frame:
                            Frame {
                                content:
                                    FrameContent::Command(Command::AssociationResponse(
                                        short_addr,
                                        status,
                                    )),
                                ..
                            },
                        ..
                    } = result?
                    {
                        return Ok::<_, MacError>(AssociationResponse {
                            device_address: zigbee_types::IeeeAddress(self.driver.ieee_address().0),
                            association_address: zigbee_types::ShortAddress(short_addr.0),
                            status,
                        });
                    }
                }
            }
        };
        select! {
            () = timeout => Ok(None),
            response = receive => response.map(Some),
        }
    }

    // an indirect (poll) response is always a unicast, so ambient broadcasts
    // never shadow it
    fn take_unicast_data(&mut self, buf: &mut [u8]) -> Result<Option<(usize, u8)>, MacError> {
        while let Some(result) = self.poll_frame() {
            let received = result?;
            if frame::is_broadcast_destination(received.frame.header.destination) {
                continue;
            }
            if let Some(data) = frame::copy_data_payload(
                &received.frame.content,
                &received.frame.payload,
                received.lqi,
                buf,
            ) {
                return Ok(Some(data));
            }
        }
        Ok(None)
    }

    // shares recv_association_response's timing discipline: waits ~4ms before
    // each drain (the RX signal may not fire even when a frame is queued) and
    // never logs in the loop (the UART critical section stalls the RX ISR)
    async fn recv_data_response(
        &mut self,
        timeout_us: u64,
        buf: &mut [u8],
    ) -> Result<Option<(usize, u8)>, MacError> {
        let timeout = Timer::after_micros(timeout_us);
        let receive = async {
            loop {
                Timer::after_micros(4000).await;
                if let Some(data) = self.take_unicast_data(buf)? {
                    return Ok::<_, MacError>(Some(data));
                }
            }
        };
        select! {
            () = timeout => Ok(None),
            result = receive => result,
        }
    }
}

impl EspMlmeInner<'_> {
    async fn scan_network(
        &mut self,
        scan_type: ScanType,
        channels: core::ops::Range<u8>,
        duration: u8,
    ) -> Result<ScanResult, MacError> {
        if !matches!(scan_type, ScanType::Active) {
            return Err(MacError::InvalidScanParams);
        }

        defmt_or_log::debug!("[MLME-SCAN] start scan");

        self.driver.listen();
        let mut pan_descriptor = Vec::new();
        for c in channels {
            if (c as usize) >= MAX_IEEE802154_CHANNELS {
                continue;
            }

            match self.scan_channel_active(c, duration).await {
                Ok(Some(mut pd)) => {
                    pan_descriptor.append(&mut pd);
                }
                Err(e) => {
                    defmt_or_log::error!(
                        "[MLME-SCAN] error on channel {}: {:?}",
                        c,
                        defmt_or_log::Debug2Format(&e)
                    );
                }
                _ => (),
            }
        }

        self.driver.end_listen();
        defmt_or_log::debug!("[MLME-SCAN] success");

        Ok(ScanResult {
            scan_type,
            pan_descriptor,
        })
    }

    async fn associate(
        &mut self,
        channel: u8,
        dest: Address,
        capabilities: CapabilityInformation,
    ) -> Result<AssociationResponse, MacError> {
        let result = self.associate_listening(channel, dest, capabilities).await;
        self.driver.end_listen();
        result
    }

    async fn associate_listening(
        &mut self,
        channel: u8,
        dest: Address,
        capabilities: CapabilityInformation,
    ) -> Result<AssociationResponse, MacError> {
        // filter on our extended address: the association response is an
        // indirect tx addressed to it (7.5.6.4). auto_ack_rx must stay
        // on to ack it — promiscuous suppresses the ack and floods the
        // RX queue with broadcasts
        self.driver.update_driver_config(|config| {
            *config = Default::default();
            config.channel = channel;
            config.pan_id = Some(dest.pan_id().0);
            config.auto_ack_tx = true;
            config.auto_ack_rx = true;
            config.promiscuous = false;
        });
        // rx on for the whole handshake regardless of macRxOnWhenIdle
        self.driver.listen();

        let ext_addr = self.driver.ieee_address();
        // 7.3.1.1: source PAN is the broadcast PAN (0xffff), source is the ext
        // addr
        let src = Address::Extended(PanId::broadcast(), ext_addr);
        let timeout_us = (A_RESPONSE_WAIT_TIME as u64) * 16;

        // retry the full handshake (7.5.3.1): a lost/unacked request leaves the
        // parent with nothing to buffer, so re-send each round. within a round
        // listen first (rx-on-when-idle parent replies directly) then poll for
        // indirect delivery. never flush — a direct response may already be
        // queued
        let mut response = None;
        'association: for _ in 0..ASSOCIATE_REQUEST_RETRIES {
            let (request, len) =
                frame::association_request(self.seq.next(), dest, Some(src), capabilities)?;
            match self.transmit_acked(&request[..len]).await {
                Ok(()) => {}
                Err(MacError::NoAck) => {
                    defmt_or_log::debug!("[MLME-ASSOCIATE] request not acked, retrying");
                    continue;
                }
                Err(e) => return Err(e),
            }
            defmt_or_log::debug!(
                "[MLME-ASSOCIATE] request acked, ack_pending={:?}",
                self.driver.last_ack_frame_pending()
            );

            // catch a directly-sent response before spending a poll round-trip
            if let Some(r) = self.recv_association_response(timeout_us).await? {
                response = Some(r);
                break 'association;
            }

            for _ in 0..ASSOCIATE_POLL_RETRIES {
                let (data_req, len) = frame::data_request(
                    self.seq.next(),
                    dest,
                    frame::source_address(
                        dest.pan_id(),
                        self.driver.short_address(),
                        self.driver.ieee_address(),
                    ),
                )?;
                match self.transmit_acked(&data_req[..len]).await {
                    Ok(()) | Err(MacError::NoAck) => {}
                    Err(e) => return Err(e),
                }
                // arm RX for the indirect response (~2-3ms after the poll ack);
                // start_receive is a no-op if already receiving. no log here —
                // the UART critical section stalls the RX ISR
                // and a TI parent replies once
                self.driver.start_receive();
                if let Some(r) = self.recv_association_response(timeout_us).await? {
                    response = Some(r);
                    break 'association;
                }
            }
        }
        let response = response.ok_or(MacError::NoData)?;

        defmt_or_log::debug!(
            "[MLME-ASSOCIATE] success, short_addr={:?}",
            response.association_address
        );

        // set the assigned short address so the hw filter accepts our unicasts
        let short = response.association_address.0;
        self.driver.update_driver_config(|config| {
            config.promiscuous = false;
            config.short_addr = Some(short);
        });

        Ok(response)
    }

    async fn poll_data(
        &mut self,
        coord_address: Address,
        buf: &mut [u8],
    ) -> Result<(usize, u8), MacError> {
        // a response elicited by an earlier poll may have landed after its
        // listen window closed; deliver it instead of flushing it away
        if let Some((len, lqi)) = self.take_unicast_data(buf)? {
            defmt_or_log::trace!("[MLME-POLL] rx buffered data len={}", len);
            return Ok((len, lqi));
        }
        // listen before tx to catch a response right after the ack
        self.driver.listen();
        let result = self.poll_listening(coord_address, buf).await;
        self.driver.end_listen();
        result
    }

    async fn poll_listening(
        &mut self,
        coord_address: Address,
        buf: &mut [u8],
    ) -> Result<(usize, u8), MacError> {
        let (data_req, len) = frame::data_request(
            self.seq.next(),
            coord_address,
            frame::source_address(
                coord_address.pan_id(),
                self.driver.short_address(),
                self.driver.ieee_address(),
            ),
        )?;
        self.transmit_acked(&data_req[..len]).await?;
        // frame pending clear in the ack means no data (IEEE 802.15.4 7.5.6.3)
        if self.driver.last_ack_frame_pending() != Some(true) {
            defmt_or_log::trace!("[MLME-POLL] no data");
            return Err(MacError::NoData);
        }
        let timeout_us = u64::from(A_MAX_FRAME_RESPONSE_TIME) * 16;
        match self.recv_data_response(timeout_us, buf).await? {
            None | Some((0, _)) => {
                defmt_or_log::trace!("[MLME-POLL] no data");
                Err(MacError::NoData)
            }
            Some((len, lqi)) => {
                defmt_or_log::trace!("[MLME-POLL] rx data len={}", len);
                Ok((len, lqi))
            }
        }
    }

    async fn transmit_data(&mut self, dest: Address, payload: &[u8]) -> Result<(), MacError> {
        // NWK broadcast addresses (0xfff8-0xffff) map to the MAC broadcast
        // address 0xffff, which is never acknowledged (IEEE 802.15.4 7.2.1.1.2)
        let is_broadcast = frame::is_broadcast(dest);
        let dest = if is_broadcast {
            frame::broadcast_destination(dest)
        } else {
            dest
        };
        let source = frame::source_address(
            dest.pan_id(),
            self.driver.short_address(),
            self.driver.ieee_address(),
        );

        let mut psdu = [0u8; frame::MAX_PHY_PACKET_SIZE];
        let len = frame::data(self.seq.next(), dest, Some(source), payload, &mut psdu)?;

        // retransmit unicasts per 7.5.6.4: a single CCA-busy or lost ack must
        // not drop a ZDO/APS response — the coordinator treats the silence as
        // an interview failure
        if is_broadcast {
            self.driver.transmit(&psdu[..len]).await?;
        } else {
            self.transmit_acked(&psdu[..len]).await?;
        }
        defmt_or_log::trace!("[MLME] tx data, len={}", len);

        Ok(())
    }
}

impl Mlme for EspMlme<'_> {
    fn ieee_address(&self) -> zigbee_types::IeeeAddress {
        zigbee_types::IeeeAddress(self.ieee_address)
    }

    async fn configure(&self, config: MacConfig) {
        // returns `()`, so `Self::lock`'s error has nowhere to go — locks
        // unbounded and skips on queue-full instead.
        let Ok(mut inner) = self.inner.lock().await else {
            defmt_or_log::error!("[MAC] radio lock queue full, skipping configure");
            return;
        };
        inner.driver.update_driver_config(|driver| {
            if let Some(channel) = config.channel {
                driver.channel = channel;
            }
            if let Some(pan_id) = config.pan_id {
                driver.pan_id = Some(pan_id.0);
            }
            if let Some(short_address) = config.short_address {
                driver.short_addr = Some(short_address.0);
            }
            if let Some(promiscuous) = config.promiscuous {
                driver.promiscuous = promiscuous;
            }
            if let Some(auto_ack_rx) = config.auto_ack_rx {
                driver.auto_ack_rx = auto_ack_rx;
            }
            if let Some(auto_ack_tx) = config.auto_ack_tx {
                driver.auto_ack_tx = auto_ack_tx;
            }
        });
        match config.rx_on_when_idle {
            Some(on) => inner.driver.set_rx_on_when_idle(on),
            None => inner.driver.idle(),
        }
    }

    async fn scan_network(
        &self,
        ty: ScanType,
        channels: core::ops::Range<u8>,
        duration: u8,
    ) -> Result<ScanResult, MacError> {
        self.lock()
            .await?
            .scan_network(ty, channels, duration)
            .await
    }

    async fn associate(
        &self,
        channel: u8,
        dest: Address,
        capabilities: CapabilityInformation,
    ) -> Result<AssociationResponse, MacError> {
        self.lock()
            .await?
            .associate(channel, dest, capabilities)
            .await
    }

    async fn poll_data(
        &self,
        coord_address: Address,
        buf: &mut [u8],
    ) -> Result<(usize, u8), MacError> {
        self.lock().await?.poll_data(coord_address, buf).await
    }

    async fn receive(&self, buf: &mut [u8]) -> Result<(usize, u8), MacError> {
        match self.receive_data(buf).await {
            Ok((len, lqi)) => {
                defmt_or_log::trace!("[MLME] rx data, len={}", len);
                Ok((len, lqi))
            }
            Err(e) => Err(e),
        }
    }

    async fn transmit_data(&self, dest: Address, payload: &[u8]) -> Result<(), MacError> {
        self.lock().await?.transmit_data(dest, payload).await
    }

    fn random_u32(&self) -> u32 {
        esp_hal::rng::Rng::new().random()
    }
}
