# wire

[![CI](https://github.com/radoxv/wire/actions/workflows/ci.yml/badge.svg)](https://github.com/radoxv/wire/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![16 modules](https://img.shields.io/badge/modules-16-2ea44f.svg)](#modules)
[![GitHub Sponsors](https://img.shields.io/badge/Sponsor-rad--ox-ea4aaa?logo=githubsponsors)](https://github.com/sponsors/rad-ox)

Explicit-policy protocol and transport adapter library for **V**: uniform
framing, endpoint parsing, session lifecycle, and TLS verification policy
(`wire` — V6 surface `net.protocols`), HTTP client/server/middleware/streaming,
schema-first RPC, pub/sub and durable-queue messaging, MQTT 5, CoAP (RFC 7252 /
RFC 7641), BLE GATT/advertisements, Thread IP mesh, Matter application
interoperability, LoRaWAN regional duty-cycle accounting, Modbus RTU/TCP,
OPC UA, CAN / CAN FD / CANopen, OMG DDS, mDNS/DNS-SD discovery, and NTP/PTP
time synchronization.

- **Mechanism strictly separated from policy:** zero values and `.unset` enum
  discriminants fail closed across every configuration, frame limit, TLS policy,
  redirect/retry policy, QoS setting, duty-cycle window, and trust policy.
  Rejected calls never partially mutate state or caller `dst` buffers.
- **Independent adapters & zero `vlib/net` shadowing:** the repository is named
  `wire` (replacing logical surface family `net`) and keeps transport, codec,
  session lifecycle, and security policy distinct behind explicit
  `*ProviderRef` / `*TransportRef` vtables—no monolithic networking framework
  and zero top-level collisions with `vlib`.
- **Honest protocol & security boundaries:**
  - `wire` delegates socket and TLS handshakes to audited `TransportProviderRef`
    implementations (`has_builtin_tls_stack() == false`).
  - `wire.http` prohibits `https -> http` redirect downgrade, rejects header
    injection/smuggling, and delegates raw socket I/O (`has_builtin_socket_server() == false`).
  - `wire.messaging` and `wire.mqtt` separate wire delivery from application
    side-effects (`guarantees_exactly_once_effects() == false`,
    `qos_2_guarantees_exactly_once_effects() == false`).
  - `wire.ble` never treats rotating BLE addresses as stable identity
    (`assumes_stable_address() == false`) and marks all advertisement payloads
    untrusted.
  - `wire.threadmesh` wraps certifiable mesh stacks without reimplementing routing
    (`implements_mesh_routing() == false`); `DatasetRef` never exposes raw
    network keys (`exposes_raw_key_material() == false`). Named `threadmesh`
    (not `thread`) to avoid collisions with V's built-in `thread` keyword in
    module-qualified type syntax.
  - `wire.lorawan` enforces regional ppm duty-cycle ceilings and replay
    protection while keeping session keys opaque
    (`exposes_raw_session_keys() == false`).
  - `wire.modbus` explicitly discloses that Modbus lacks protocol-level
    authentication (`has_protocol_authentication() == false`).
  - `wire.can` enforces ISO 11898-1 frame/DLC/error-state rules while explicitly
    disclaiming safety certification (`is_safety_certified() == false`).
  - `wire.discovery` marks every mDNS/DNS-SD endpoint `.unverified_hint`
    (`authenticates_identity() == false`).
  - `wire.timesync` keeps civil wall-clock epochs (`wall_utc` / `tai_ptp`)
    strictly separated from local monotonic clocks for elapsed/holdover math.
- **Dual memory mode (GC default & `-gc none`):** designed and gated for **0
  leaks** under Linux GCC ASan/LSan/UBSan (`make lsan` and `make ext-probe`)
  and **0 diagnostics** under `vlint` (`make lint`).
- **Strictly acyclic Phase-05 DAG:** runtime dependencies are limited
  exclusively to lower-layer V6 repositories declared in [`v.mod`](v.mod) and
  pinned in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) `v_deps`,
  audited by [`tools/check_imports.py`](tools/check_imports.py).

## Installation

Toolchain and analyzer baselines are pinned in [`.v-version`](.v-version),
[`tools/v-commit`](tools/v-commit), [`vlint.toml`](vlint.toml), and
[`.github/workflows/ci.yml`](.github/workflows/ci.yml). Add `radoxv/wire` and
its direct dependencies to your `v.mod`:

```v
Module {
	name: 'my_app'
	version: '0.1.0'
	dependencies: [
		'https://github.com/radoxv/wire',
		'https://github.com/radoxv/base',
		'https://github.com/radoxv/memory',
		'https://github.com/radoxv/codec',
		'https://github.com/radoxv/tasks',
		'https://github.com/radoxv/embedded',
		'https://github.com/radoxv/flow',
		'https://github.com/radoxv/inspect',
		'https://github.com/radoxv/observe',
		'https://github.com/radoxv/security',
	]
}
```

## Quick Start

Parse a strict endpoint URI, round-trip a CRC32C-verified wire frame, match an
MQTT 5.0 topic filter with `$SYS` isolation, verify a Modbus RTU frame, check
OMG DDS RxO QoS compatibility, and compute an exact NTP 4-timestamp clock
offset under `-gc none`.

```v
module main

import codec
import wire
import wire.dds
import wire.modbus
import wire.mqtt
import wire.timesync

fn check_framing() ! {
	schemes := ['https', 'mqtts']
	defer {
		unsafe { (&array(&schemes)).free() }
	}
	mut ep := wire.parse_endpoint('mqtts://broker.acme.test:8883/telemetry', schemes, 256)!
	defer {
		ep.destroy()
	}
	assert ep.is_secure_scheme()

	limits := wire.FrameLimits{
		max_frame_bytes:  256
		max_header_bytes: 64
	}
	payload := [u8(0xde), 0xad, 0xbe, 0xef]
	defer {
		unsafe { payload.free() }
	}
	mut buf := []u8{len: 128}
	defer {
		unsafe { buf.free() }
	}
	n := wire.encode_wire_frame_into(wire.Frame{
		kind:     1
		flags:    0
		sequence: 42
		payload:  payload
	}, mut buf, .crc32c, limits)!
	mut decoded, _ := wire.decode_wire_frame(buf[..n], .crc32c, limits)!
	defer {
		decoded.destroy()
	}
	assert decoded.sequence == 42
	_ = codec.ChecksumPolicy.crc32c
}

fn check_protocols() ! {
	assert mqtt.topic_matches('sensors/+/temp', 'sensors/bay1/temp')!
	assert !mqtt.topic_matches('#', '\$SYS/broker/load')!

	pdu := [u8(0x03), 0x00, 0x0a, 0x00, 0x02]
	defer {
		unsafe { pdu.free() }
	}
	mut rtu := []u8{len: 16}
	defer {
		unsafe { rtu.free() }
	}
	rtu_len := modbus.encode_rtu_frame_into(1, pdu, mut rtu)!
	unit_id, view := modbus.decode_rtu_frame(rtu[..rtu_len])!
	assert unit_id == 1 && view.len == 5

	offered := dds.Qos{
		reliability:   .reliable
		durability:    .transient_local
		history:       .keep_last
		history_depth: 8
		deadline_ns:   10_000_000
		max_samples:   32
	}
	requested := dds.Qos{
		reliability:   .best_effort
		durability:    .volatile
		history:       .keep_last
		history_depth: 4
		deadline_ns:   50_000_000
		max_samples:   16
	}
	assert dds.is_rxo_compatible(offered, requested)!
}

fn check_timesync() ! {
	sample := timesync.TimeSample{
		protocol:           .ntp_v4
		domain:             .wall_utc
		source_id:          'ntp1.acme.test'
		t1_client_tx_ns:    1_000_000_000
		t2_server_rx_ns:    1_005_000_000
		t3_server_tx_ns:    1_006_000_000
		t4_client_rx_ns:    1_011_000_000
		root_dispersion_ns: 200_000
		stratum:            2
		observed_mono_ns:   500_000_000
	}
	off := timesync.compute_offset(&sample)!
	assert off.offset_ns == 0 && off.rtt_ns == 10_000_000
}

fn run() ! {
	check_framing()!
	check_protocols()!
	check_timesync()!
}

fn main() {
	run() or { panic(err) }
}
```

Run the bundled end-to-end example with
`V_C_ERROR_BUG_REPORT_DISABLED=1 make test`.

## Modules

| Module | V6 Surface | Error Range | Specification |
| --- | --- | --- | --- |
| `wire` | `net.protocols` (P1) | `130000..130099` | [`docs/modules/wire.md`](docs/modules/wire.md) |
| `wire.http` | `http` (P1) | `130100..130199` | [`docs/modules/http.md`](docs/modules/http.md) |
| `wire.rpc` | `rpc` (P2) | `130200..130299` | [`docs/modules/rpc.md`](docs/modules/rpc.md) |
| `wire.messaging` | `messaging` (P1) | `130300..130399` | [`docs/modules/messaging.md`](docs/modules/messaging.md) |
| `wire.mqtt` | `net.mqtt` (P1) | `130400..130499` | [`docs/modules/mqtt.md`](docs/modules/mqtt.md) |
| `wire.coap` | `net.coap` (P2) | `130500..130599` | [`docs/modules/coap.md`](docs/modules/coap.md) |
| `wire.ble` | `net.ble` (P2) | `130600..130699` | [`docs/modules/ble.md`](docs/modules/ble.md) |
| `wire.threadmesh` | `net.thread` (P2) | `130700..130799` | [`docs/modules/threadmesh.md`](docs/modules/threadmesh.md) |
| `wire.matter` | `net.matter` (P2) | `130800..130899` | [`docs/modules/matter.md`](docs/modules/matter.md) |
| `wire.lorawan` | `net.lorawan` (P2) | `130900..130999` | [`docs/modules/lorawan.md`](docs/modules/lorawan.md) |
| `wire.modbus` | `net.modbus` (P2) | `131000..131099` | [`docs/modules/modbus.md`](docs/modules/modbus.md) |
| `wire.opcua` | `net.opcua` (P2) | `131100..131199` | [`docs/modules/opcua.md`](docs/modules/opcua.md) |
| `wire.can` | `net.can` (P2) | `131200..131299` | [`docs/modules/can.md`](docs/modules/can.md) |
| `wire.dds` | `net.dds` (P2) | `131300..131399` | [`docs/modules/dds.md`](docs/modules/dds.md) |
| `wire.discovery` | `net.discovery` (P2) | `131400..131499` | [`docs/modules/discovery.md`](docs/modules/discovery.md) |
| `wire.timesync` | `net.timesync` (P1) | `131500..131599` | [`docs/modules/timesync.md`](docs/modules/timesync.md) |

## Documentation

- [Architecture & Import DAG](docs/architecture.md) and [API Design Standard](docs/api-design.md)
- [Ownership, Lifetime (`-gc none`) & Error Atomicity](docs/ownership-lifetime.md)
- [Mathematical Laws & Independent Oracles](docs/laws.md)
- [Behavioural Contract (DRIFT)](docs/contract.md), [Testing Strategy](docs/testing.md), and [Evidence & Reproducibility](docs/evidence.md)
- [Governance](docs/governance.md), [Release Checklist](docs/release.md), and [Changelog](CHANGELOG.md)

## Verification & Development

All behavioural contracts live under `.drift/contracts/` (16 contracts / 144 cases
verified via `make drift-check` and `make drift-gate`). Run the full local
pre-flight with:

```sh
V_C_ERROR_BUG_REPORT_DISABLED=1 make check
```

Individual gates: `make check-imports`, `make check-docs`, `make ext-probe`,
`make fmt`, `make vet`, `make test`, `make lsan`, `make lint`,
`make bridge-provenance`, `make drift-check`, `make drift-gate`, and
`make package`.

## Community & Support

- [Contributing](https://github.com/radoxv/.github/blob/main/CONTRIBUTING.md) · [Code of Conduct](https://github.com/radoxv/.github/blob/main/CODE_OF_CONDUCT.md)
- [Support](https://github.com/radoxv/.github/blob/main/SUPPORT.md) · [Security reporting](.github/SECURITY.md) · [Changelog](CHANGELOG.md)
- Sponsor development on GitHub Sponsors: [rad-ox](https://github.com/sponsors/rad-ox)

## License

MIT License ([`LICENSE`](LICENSE)).
