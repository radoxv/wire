# wire

[![CI](https://img.shields.io/github/actions/workflow/status/radoxv/wire/ci.yml?branch=main&label=CI&style=flat-square)](https://github.com/radoxv/wire/actions/workflows/ci.yml)
![V 0.5.3](https://img.shields.io/badge/V-0.5.3-5D87BF?style=flat-square)
[![License: MIT](https://img.shields.io/badge/license-MIT-455A64?style=flat-square)](LICENSE)
[![Sponsor](https://img.shields.io/badge/sponsor-rad--ox-EA4AAA?style=flat-square&logo=githubsponsors)](https://github.com/sponsors/rad-ox)

Networking and industrial protocol adapters for V: framing and TLS policies,
HTTP, RPC, messaging, MQTT 5, CoAP, BLE, Thread, Matter, LoRaWAN, Modbus,
OPC UA, CAN, OMG DDS, mDNS/DNS-SD discovery, and NTP/PTP time sync.

- **Decoupled adapters:** keeps framing, protocol state, session lifecycle, and security policy separate behind `*ProviderRef`/`*TransportRef` vtables, with no `vlib/net` shadowing.
- **Explicit limits & fail-closed parsing:** frame bounds, redirect rules, QoS settings, and duty-cycle windows are required up front; rejected calls leave state and caller buffers untouched.
- **GC and `-gc none`:** owning types clean up via idempotent `destroy()`; Linux CI checks 0 leaks under ASan/LSan/UBSan.

## Installation

Install into `VMODULES` (`v install https://github.com/radoxv/wire`), or declare
direct dependencies in `v.mod` (exact tested refs including transitive deps
live in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

<details>
<summary><code>v.mod</code> dependencies (10 entries)</summary>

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

</details>

For verified multi-module installation from pinned release tarballs, see the
[organization distribution guide](https://github.com/radoxv/.github/blob/main/README.md#ecosystem-bill-of-materials-bom-and-clean-room-smoke-test)
([`ecosystem/versions.json`](https://github.com/radoxv/.github/blob/main/ecosystem/versions.json)
and [`tools/bootstrap_vmodules.py`](https://github.com/radoxv/.github/blob/main/tools/bootstrap_vmodules.py)).

## Quick Start

Match an MQTT 5 topic filter with `$SYS` isolation, check DDS RxO QoS
compatibility, and compute an NTP 4-timestamp clock offset:

```v
module main

import base.errors
import wire.dds
import wire.mqtt
import wire.timesync

fn run() ! {
	assert mqtt.topic_matches('sensors/+/temp', 'sensors/bay1/temp')!
	assert !mqtt.topic_matches('#', '\$SYS/broker/load')!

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

fn main() {
	run() or {
		errors.destroy_error(err)
		eprintln('wire quick start failed')
		exit(1)
	}
}
```

See [`examples/basic/main.v`](examples/basic/main.v) for URI parsing, CRC32C
framing, and Modbus RTU round-trips (verified leak-free under `-gc none` with
`make lsan`).

## Modules

`wire.threadmesh` avoids colliding with V's `thread` keyword in qualified type
syntax.

<details open>
<summary><strong>Core Framing, Web &amp; Messaging</strong> (6 modules)</summary>

| Module | Import | Summary |
| :--- | :--- | :--- |
| [Wire](docs/modules/wire.md) | `import wire` | Endpoint parsing, CRC32C wire framing, session lifecycle, TLS policy |
| [HTTP](docs/modules/http.md) | `import wire.http` | HTTP client/server/middleware/streaming adapters with downgrade and smuggling guards |
| [RPC](docs/modules/rpc.md) | `import wire.rpc` | Schema-first RPC framing, deadlines, and status codes |
| [Messaging](docs/modules/messaging.md) | `import wire.messaging` | Pub/sub, weighted rendezvous routing, and epoch-fenced FIFO delivery adapters |
| [MQTT](docs/modules/mqtt.md) | `import wire.mqtt` | MQTT 5 topic matching, packet framing, QoS, and `$SYS` isolation |
| [CoAP](docs/modules/coap.md) | `import wire.coap` | RFC 7252 / RFC 7641 CoAP message and observe adapters |

</details>

<details>
<summary><strong>Wireless, Mesh, Industrial, Discovery &amp; Time</strong> (10 modules)</summary>

| Module | Import | Summary |
| :--- | :--- | :--- |
| [BLE](docs/modules/ble.md) | `import wire.ble` | GATT and untrusted advertisement parsing with rotating-address hygiene |
| [Thread Mesh](docs/modules/threadmesh.md) | `import wire.threadmesh` | Thread dataset/mesh stack wrappers with opaque network keys |
| [Matter](docs/modules/matter.md) | `import wire.matter` | Matter cluster and fabric interoperability adapters |
| [LoRaWAN](docs/modules/lorawan.md) | `import wire.lorawan` | Regional ppm duty-cycle accounting, replay protection, opaque session keys |
| [Modbus](docs/modules/modbus.md) | `import wire.modbus` | Modbus RTU/TCP framing and register bounds checks |
| [OPC UA](docs/modules/opcua.md) | `import wire.opcua` | OPC UA session, node, and security policy adapters |
| [CAN](docs/modules/can.md) | `import wire.can` | ISO 11898-1 CAN / CAN FD / CANopen frame validation |
| [DDS](docs/modules/dds.md) | `import wire.dds` | OMG DDS RxO QoS compatibility and topic adapters |
| [Discovery](docs/modules/discovery.md) | `import wire.discovery` | mDNS/DNS-SD service hints tagged `.unverified_hint` |
| [TimeSync](docs/modules/timesync.md) | `import wire.timesync` | NTP/PTP offset math separating wall epochs (`wall_utc`/`tai_ptp`) from monotonic holdover |

</details>

## Scope & Limits

- **No bundled TLS or socket server:** `wire` and `wire.http` delegate raw sockets and TLS handshakes to caller-provided `TransportProviderRef` implementations; `wire.threadmesh` wraps external mesh stacks rather than implementing routing.
- **Wire QoS is not application idempotency:** `wire.messaging` and `wire.mqtt` (including QoS 2) do not guarantee exactly-once application side effects.
- **Unauthenticated protocol realities:** Modbus has no protocol-level auth, mDNS/DNS-SD entries are unverified hints, BLE addresses rotate and are never stable identity, and `wire.can` is not safety-certified.

## Documentation

- [Architecture & Import DAG](docs/architecture.md) · [API Design](docs/api-design.md) · [Ownership & Lifetime (`-gc none`)](docs/ownership-lifetime.md) · [TLS Adapter Contract](docs/tls-adapters.md)
- [Mathematical Laws](docs/laws.md) · [Behaviour Contracts (DRIFT)](docs/contract.md) · [Testing](docs/testing.md)
- [Governance](docs/governance.md) · [Evidence](docs/evidence.md) · [Release Checklist](docs/release.md) · [Changelog](CHANGELOG.md)

## Verification & Development

Pins live in [`.v-version`](.v-version), [`tools/v-commit`](tools/v-commit),
[`vlint.toml`](vlint.toml), [`tools/drift/cli-version`](tools/drift/cli-version),
and [`.github/workflows/ci.yml`](.github/workflows/ci.yml) (16 contracts / 169
cases, including the TLS amendments pending owner approval).

```sh
V_C_ERROR_BUG_REPORT_DISABLED=1 make check     # local verification gate (excludes TSan)
V_C_ERROR_BUG_REPORT_DISABLED=1 make check-ci  # Linux CI parity (runs make check && make tsan)
make package                                   # reproducible source archive and SHA256SUMS in .build/dist
```

<details>
<summary>Individual verification targets</summary>

`make check-imports`, `make check-docs`, `make ext-probe`, `make fmt`, `make vet`, `make test`, `make lsan`, `make tsan`, `make check-ci`, `make lint`, `make bridge-provenance`, `make drift-check`, and `make drift-gate`.

</details>

Shared CI in [`radoxv/.github`](https://github.com/radoxv/.github) runs docs
checks, native Linux/Windows tests, Linux ASan/LSan/UBSan and TSan checks,
`vlint`, and DRIFT schema validation. The mutation-backed DRIFT gate runs
locally and on protected releases.

## Community & Support

- [Contributing](https://github.com/radoxv/.github/blob/main/CONTRIBUTING.md) · [Code of Conduct](https://github.com/radoxv/.github/blob/main/CODE_OF_CONDUCT.md)
- [Support](https://github.com/radoxv/.github/blob/main/SUPPORT.md) · [Security reporting](.github/SECURITY.md) · [Changelog](CHANGELOG.md)
- Sponsor development on GitHub Sponsors: [rad-ox](https://github.com/sponsors/rad-ox)

## License

MIT — see [`LICENSE`](LICENSE).
