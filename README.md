# Zigbee in Rust

[![Crates.io](https://img.shields.io/crates/v/zigbee?style=for-the-badge)](https://crates.io/crates/zigbee)
[![docs.rs](https://img.shields.io/docsrs/zigbee?style=for-the-badge)](https://docs.rs/zigbee)
![GitHub Workflow Status](https://img.shields.io/github/actions/workflow/status/zigbee-rs/zigbee-rs/ci.yaml?style=for-the-badge)
[![License](https://img.shields.io/crates/l/zigbee?style=for-the-badge)](https://github.com/zigbee-rs/zigbee-rs#license)
[![Matrix](https://img.shields.io/matrix/zigbee:matrix.org?style=for-the-badge)](https://matrix.to/#/#zigbee:matrix.org)

A `no_std`, async Zigbee protocol stack written in pure Rust — no vendor blob,
no C SDK. It runs on bare-metal microcontrollers with an IEEE 802.15.4 radio
and joins existing Zigbee networks (Zigbee2MQTT, ZHA, deCONZ, vendor hubs).

_Zigbee is a low-power wireless mesh protocol for smart home and industrial
devices: sensors, lights, switches and meters talking to a coordinator._

## ✨ Capabilities

**Specification** (Zigbee R22, BDB 3.0.1, ZCL Rev 8)
- [x] End devices, including sleepy end devices
- [x] Network steering and rejoin
- [x] Network and APS security
- [x] ZDO device and service discovery, binding
- [x] Zigbee Cluster Library with common clusters and attribute reporting
- [ ] Routers
- [ ] Coordinators and network formation
- [ ] Finding & binding and touchlink

**Platforms**
- [x] ESP32-C6, ESP32-H2, ESP32-C5 (via [esp-hal](https://github.com/esp-rs/esp-hal))
- [ ] nRF52

## 🚀 Usage

```toml
[dependencies]
zigbee = "0.1"
```

The `zigbee` crate is the one an application depends on. It re-exports every
layer of the stack and adds the runtime that drives them: describe the device
once with a `StackConfig`, build a `Stack` on top of a MAC, and spawn
`Stack::run`, which commissions the device and keeps it on the network.

```rust,ignore
let stack = STACK.init(Stack::new(mac, Delay, config, handler, storage));
spawner.spawn(stack_task(stack));  // stack.run(): commission, then stay on
stack.wait_until_joined().await;   // ready to talk to the network
```

See the [examples](https://github.com/zigbee-rs/zigbee-rs/tree/main/examples)
for complete firmware and the [API documentation](https://docs.rs/zigbee) for
details.

## 📦 Crates

| Crate | Purpose |
|-------|---------|
| [`zigbee`](https://crates.io/crates/zigbee) | Entry point: re-exports all layers, adds the application runtime (receive loop, link maintenance, commissioning) |
| [`zigbee-core`](https://crates.io/crates/zigbee-core) | NWK, APS, security and ZDO — addressing, keys, trust center, discovery, joining ([Zigbee Specification R22](https://csa-iot.org/wp-content/uploads/2022/01/docs-05-3474-22-0csg-zigbee-specification-1.pdf)) |
| [`zigbee-base-device-behavior`](https://crates.io/crates/zigbee-base-device-behavior) | Commissioning procedures every device must support ([BDB 3.0.1](https://csa-iot.org/wp-content/uploads/2022/12/16-02828-012-PRO-BDB-v3.0.1-Specification.pdf)) |
| [`zigbee-cluster-library`](https://crates.io/crates/zigbee-cluster-library) | ZCL frames, attributes, reporting and standard clusters ([ZCL Rev 8](https://csa-iot.org/wp-content/uploads/2022/01/07-5123-08-Zigbee-Cluster-Library-1.pdf)) |
| [`zigbee-mac`](https://crates.io/crates/zigbee-mac) | IEEE 802.15.4 MAC abstraction (`Mlme` trait) and the Espressif radio backend |
| [`zigbee-types`](https://crates.io/crates/zigbee-types) | Shared types (`ShortAddress`, `IeeeAddress`, …) |

## 📺 Examples

| Example | Description |
|---------|-------------|
| [`esp-sensor`](https://github.com/zigbee-rs/zigbee-rs/tree/main/examples/esp-sensor) | Join a network as an end device using network steering |
| [`esp-discovery`](https://github.com/zigbee-rs/zigbee-rs/tree/main/examples/esp-discovery) | Scan channels 11–26 and list nearby Zigbee networks |
| [`nrf52-sensor`](https://github.com/zigbee-rs/zigbee-rs/tree/main/examples/nrf52-sensor) | End device on nRF52 hardware (in progress) |
| [`esp-simple-sniffer`](https://github.com/zigbee-rs/zigbee-rs/tree/main/examples/esp-simple-sniffer) | Promiscuous IEEE 802.15.4 sniffer printing NWK frames |

## 🏛️ License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](https://github.com/zigbee-rs/zigbee-rs/blob/main/LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
- MIT license ([LICENSE-MIT](https://github.com/zigbee-rs/zigbee-rs/blob/main/LICENSE-MIT) or http://opensource.org/licenses/MIT)

## 🧩 Contribution

This is a free and open project and lives from contributions of the community.

See the [Contribution Guide](https://github.com/zigbee-rs/zigbee-rs/blob/main/CONTRIBUTING.md).
