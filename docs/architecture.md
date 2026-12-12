# Architecture & Import DAG — `radoxv/wire`

`radoxv/wire` is a Phase-05 specialist repository in the V6 ecosystem covering
all 16 assigned networking, messaging, industrial, and IoT protocol surfaces
through **16 one-level V modules** (root `wire` + 15 submodules) with zero
`vlib` name collisions and a strictly acyclic 3-layer dependency graph.

## 1. Surface-to-Module Mapping

| Layer | Module | V6 Surface | Priority | Error Range | Rationale |
| --- | --- | --- | --- | --- | --- |
| 0 | `wire` | `net.protocols` | P1 | `130000..130099` | Uniform `Endpoint`, `TlsPolicy`, `ReconnectPolicy`, bounded `Frame`, and `Connection` session boundary |
| 1 | `wire.http` | `http` | P1 | `130100..130199` | Strict HTTP request/response/headers, anti-downgrade redirects, idempotency-guarded retries, bounded server |
| 1 | `wire.messaging` | `messaging` | P1 | `130300..130399` | Pub/sub & durable-queue adapter with ack/nack/expiry redelivery, dedup, and dead-letter accounting |
| 1 | `wire.coap` | `net.coap` | P2 | `130500..130599` | RFC 7252 binary packet codec, RFC 7641 §3.4 Observe freshness, DTLS-gated client |
| 1 | `wire.ble` | `net.ble` | P2 | `130600..130699` | Permission-gated BLE GATT adapter, untrusted AD parser, RPA privacy-aware `Peripheral` |
| 1 | `wire.threadmesh` | `net.thread` | P2 | `130700..130799` | Certifiable Thread mesh adapter (named `threadmesh` to avoid V's `thread` keyword in `&mod.Type`) with zero-key-exposure `DatasetRef` |
| 1 | `wire.lorawan` | `net.lorawan` | P2 | `130900..130999` | Regional LoRaWAN duty-cycle ppm tracker, replay-protected readings, opaque `SessionInfo` |
| 1 | `wire.modbus` | `net.modbus` | P2 | `131000..131099` | CRC-16/Modbus, RTU & TCP MBAP codecs, overlap-checked `RegisterMap`, unauthenticated protocol disclosure |
| 1 | `wire.opcua` | `net.opcua` | P2 | `131100..131199` | Certificate-pinning `TrustPolicy`, `NodeRef`, `DataValue` status/timestamps, sequence-checked `Subscription` |
| 1 | `wire.can` | `net.can` | P2 | `131200..131299` | ISO 11898-1 CAN/CAN FD framing & DLC bijection, error-state `BusStatus`, CANopen `NodeRef` |
| 1 | `wire.discovery` | `net.discovery` | P2 | `131400..131499` | RFC 6763 DNS-SD service validation, bounded TTL cache, unauthenticated `.unverified_hint` boundary |
| 1 | `wire.timesync` | `net.timesync` | P1 | `131500..131599` | Exact 4-timestamp NTP/PTP offset/RTT/uncertainty calculation and holdover state machine |
| 2 | `wire.rpc` | `rpc` | P2 | `130200..130299` | Schema-first RPC (`codec.schema`), deadline propagation, typed routing, `flow.Channel` streaming |
| 2 | `wire.mqtt` | `net.mqtt` | P1 | `130400..130499` | MQTT 5.0 VBI codec, §4.7 wildcard/`$`-topic matcher, QoS semantics, TLS/identity-gated client |
| 2 | `wire.matter` | `net.matter` | P2 | `130800..130899` | Matter `Fabric`, schema-versioned `Cluster`, typed `Attribute`, ACL-enforced `Node` over `wire.threadmesh` |
| 2 | `wire.dds` | `net.dds` | P2 | `131300..131399` | OMG DDS RxO QoS compatibility law, schema-bound `Topic`, bounded `DataWriter`/`DataReader` |

## 2. Allowed External Runtime Dependencies (Phase-05 DAG)

Direct runtime imports are restricted exclusively to the lower-layer V6
repositories declared in `v.mod` and verified by `tools/check_imports.py`:

- `radoxv/base`: `base.clock`, `base.context` (aliased `as bctx`), `base.errors`
- `radoxv/memory`: `memory` (checked arithmetic and buffer helpers)
- `radoxv/codec`: `codec` (framing, endianness, limits), `codec.json`, `codec.schema`
- `radoxv/tasks`: `tasks.byteio` (bounded transfer), `tasks.resilience` (`RetryPolicy`, seeded backoff)
- `radoxv/embedded`: `embedded.hal` (`SampleQuality`)
- `radoxv/flow`: `flow` (`Channel` bounded backpressure)
- `radoxv/inspect`: `inspect` (`Digest`)
- `radoxv/observe`: `observe` (`ClockRef`, `TraceContext`)
- `radoxv/security`: `security` (`Principal`), `security.capabilities` (`NetworkEgressCapability`), `security.identity` (`Identity`)
- Audited `vlib` only: `math`, `sync`, `time`

Forbidden in production: `drift_v`, `log` (`vlib/log`), and all lateral or
higher-layer repositories (`iot`, `ai`, `app`, `tensor`, `compute`, `query`,
`search`, `energy`, `geometry`, `linalg`, `observations`, `quantum`,
`robotics`, `science`, `simulation`, `syncdata`).

## 3. Protocol Architecture Principles

1. **Four-way separation:** transport I/O, wire framing/codec, session
   lifecycle, and security/retry policy are separate, independently testable
   concerns.
2. **No home-made TLS/mesh/radio stacks:** cryptographic transport (TLS/DTLS),
   Thread routing, BLE HCI/GATT radios, LoRaWAN MAC/keys, and OPC UA PKI cross
   explicit `*ProviderRef` / `*TransportRef` vtables.
3. **Fail-closed limits before allocation:** every parser and frame decoder
   checks header bounds and explicit `*Limits` before allocating heap memory.
4. **Honest epistemic disclosure:** protocol limitations (no built-in TLS, no
   Modbus auth, no mDNS identity proof, no CAN safety certification, no wire
   exactly-once application effects) are encoded as queryable predicates.
