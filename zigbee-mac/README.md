# Zigbee MAC Interface

This crate contains the required MAC layer primitives of the IEEE 802.15.4 standard used by the Zigbee's protocol higher layers.

The `Mac` trait is the seam between the stack and the MAC sub-layer: everything above it
is generic over the implementation, so the stack itself stays free of any chip or
vendor dependency. Most radios implement the smaller `Radio` and get `Mac` from
`SoftMac<R>`.

It also keeps the crate free of a framework. The state machine's only platform dependency is
`critical-section`, which every embedded framework implements; the timer comes from the
driver's `Delay`, so nothing here forces an executor, a timekeeper or an async runtime on the
application. The backend features pull in whatever their silicon's crates need.

## Contents

| Area | Items |
|------|-------|
| MAC | `Mac` — the MLME and MCPS primitives the NWK layer uses: scan, associate, poll, transmit and receive |
| Software MAC | `SoftMac<R>` — implements `Mac` as one state machine over any `Radio` |
| Radio | `Radio` — what a radio must do: transmit and receive PSDUs, set the filter |
| Configuration | `MacConfig`, `ScanType`, `ScanResult`, `PanDescriptor`, `AssociationResponse` |
| Addressing | `Address`, `ExtendedAddress`, `PanId`, `MacShortAddress`, re-exported from [`ieee802154`](https://crates.io/crates/ieee802154) |
| Errors | `MacError` |
| Parent | `ParentMac`, `ParentRadio` — behind the `parent` feature: what a router or coordinator adds (see below) |

## Radio backends

The MAC is split in two. `SoftMac<R>` holds everything the standard dictates — frame layouts,
retry counts, the order of a poll and its listen, which timeout applies where — once, for
every radio. Below it, a `Radio` does only what its silicon requires:
transmit and receive PSDUs, and set the hardware address filter. Adding a radio does not touch
the protocol logic, and `zigbee-core` never learns which radio it is running on.

| Backend | Feature | Status |
|---------|---------|--------|
| ESP32-C6 | `esp32c6` | available, hardware-tested |
| ESP32-H2 | `esp32h2` | available, hardware-tested |
| ESP32-C5 | `esp32c5` | available, compile-tested only |
| any other radio | — | implement `Radio` |
| a radio with its own MAC | — | implement `Mac` |

### Another radio

A backend in this crate needs a feature, because its chip's crates are optional dependencies.
**One in your own crate needs none** — the default build is the state machine with no radio at
all:

```toml
[dependencies]
zigbee-mac = "0.1"   # no backend feature
```

```rust
use zigbee_mac::mlme::SoftMac;
use zigbee_mac::radio::{
    AckRequest, RadioConfig, Radio, RandomSource, RxMeta, RxWaiter, TxOutcome,
};

struct MyRadio { /* ... */ }

impl Radio for MyRadio {
    type Error = MyError;   // needs `impl From<MyError> for MacError`, or map onto
                            // `MacError::Radio("my-radio")`
    type Delay = MyDelay;   // any `embedded_hal_async::delay::DelayNs`; the MAC
                            // times out with yours rather than imposing a timer
    type RxWaiter = MyRxWaiter; // wakes the MAC when a frame arrives
    type Random = MyRng;        // any `RandomSource`, usable without the radio
    // the delay, the rx waiter, the random source, the address,
    // `configure(&RadioConfig)`, `transmit` and `try_receive`
}

// `zigbee::Stack` is generic over the `Mac` and holds it
let mlme = SoftMac::new(MyRadio::new(/* ... */));
```

The crate ships such a driver behind its `mock` feature — `MockRadio` implements
`Radio` with no backend feature enabled and drives the state machine on the host, in this
crate's tests and in the stack's — so this path is covered by CI rather than merely
documented.

A radio that runs the 802.15.4 MAC itself, such as a MAC coprocessor that takes
MLME and MCPS requests, implements `Mac` instead and leaves `SoftMac<R>` out.

These three are the only Espressif SoCs with an 802.15.4 radio.
They share one `esp-radio` backed backend (`zigbee_mac::esp`), and the chip feature only selects
which chip the `esp-*` crates are built for. The features are mutually exclusive, and no backend is enabled by default.

Implementing `Radio`, or `Mac` for a radio with its own MAC, is the only thing a new platform needs; nothing above this crate has to change.

## Parent devices

Routers and coordinators need more of the MAC than an end device: they answer beacon
requests, let devices associate, and hold frames for children that sleep and poll. The
additive `parent` feature adds that on top of the above:

- `ParentMac: Mac` — MLME-START, `macAssociationPermit`, `macBeaconPayload`,
  MLME-ASSOCIATE.indication and .response, MCPS-DATA with indirect transmission, and
  MLME-COMM-STATUS. `SoftMac<R>` implements it for any `R: ParentRadio`.
- `ParentRadio: Radio` — a per-device frame pending table for the acknowledgement to a
  data request, and a monotonic clock for `macTransactionPersistenceTime`.

`MockRadio` implements `ParentRadio`; no hardware backend does yet. The feature adds the
parent's state to `SoftMac<R>` (indirect transactions, buffered indications, the beacon
payload) and the code that serves them: on the ESP32-C6 `esp-sensor` example about 3 KB of RAM
and 8 KB of flash, so an end-device firmware leaves it off. Note that any crate
in the dependency graph that enables `parent` makes every `SoftMac<R>` carry it.

## 🏛️ License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or http://opensource.org/licenses/MIT)

## 🧩 Contribution

This is a free and open project and lives from contributions of the community.

See our [Contribution Guide](CONTRIBUTING.md)
