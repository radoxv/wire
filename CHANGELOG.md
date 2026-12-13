# Changelog

All notable changes to `radoxv/wire` are documented in this file.

## [Unreleased]

## 0.1.1

- **`wire.mqtt`:** synchronize `Client.is_connected()` and `Client.subscription_count()`
  under `Client.mtx` to fix data races with concurrent `connect`, `disconnect`,
  `subscribe`, and `unsubscribe` calls.
- **`wire.threadmesh`:** synchronize `Network.state()` under a dedicated
  `Network.state_mtx` (separate from the lifecycle callback mutex `Network.mtx`)
  to fix a data race with concurrent `attach` and `detach` transitions without
  introducing re-entrancy deadlocks from provider callbacks.
- **`wire.http` tests:** replace the racy `srv.active = 1` + `sleep(1ms)` shutdown
  grace test with deterministic barrier-synchronized tests exercising a real
  in-flight handler, simultaneous rejection of new requests, grace timeout, and
  graceful drain completion, with bounded monotonic watchdog timeouts on
  synchronized wait helpers.
- **TSan & CI:** add concurrent `spawn` TSan tests across representative
  mutex-protected surfaces (`wire`, `wire.http`, `wire.rpc`, `wire.messaging`,
  `wire.mqtt`, `wire.threadmesh`, and `wire.can`), add a fail-closed `make tsan`
  target, and enable `run_tsan: true` in CI.

## 0.1.0

- Complete Phase-05 implementation and verification across all 16 V6 `wire`
  surfaces (`130000..131599`) with dual GC / `-gc none` support:
  - Root module `wire` (`net.protocols`, `130000..130099`): strict RFC 3986 subset
    `Endpoint` parsing/formatting/cloning and `security.capabilities` egress
    authorization, fail-closed `TlsPolicy` and `ReconnectPolicy` (reusing
    `tasks.resilience`), `codec`-backed CRC32C-verified bounded `Frame`
    encode/decode, and `TransportProviderRef`-backed `Connection`.
  - Submodule `wire.http` (`http`, `130100..130199`): strict RFC 9110/9112
    `Header` validation rejecting CR/LF injection and request smuggling, header
    enumeration (`header_at`), bounded `Request` and cancellable streaming
    `Response` (`BodyReaderRef`), `Client` with middleware chain, anti-downgrade
    `RedirectPolicy`, fail-closed `PlaintextPolicy`/`RetryMode`, and bounded
    `Server` with graceful shutdown.
  - Submodule `wire.rpc` (`rpc`, `130200..130299`): schema-first `MethodSpec`,
    `codec.schema` compatibility enforcement, fail-closed `DeadlinePolicy`,
    transport-verified `security.identity.Identity` auth boundary in `Server`,
    and `flow.Channel`-backed backpressure `Stream`.
  - Submodule `wire.messaging` (`messaging`, `130300..130399`): bounded
    in-memory `Broker` (`is_durable() == false`), `Publisher`, and `Subscription`
    with `try_receive() !(Message, bool)`, attempt-scoped `DeliveryReceipt`,
    idempotency deduplication, `NackAction`, ack-timeout redelivery, and
    inspectable dead-letter queue.
  - Submodule `wire.mqtt` (`net.mqtt`, `130400..130499`): MQTT 5.0 canonical
    Variable Byte Integer codec, §4.7 topic validation and wildcard matcher with
    `$`-prefix isolation, explicit `Qos`/`PlaintextPolicy`/`KeepAliveMode`,
    `unsubscribe`, and identity/TLS-gated `Client`.
  - Submodule `wire.coap` (`net.coap`, `130500..130599`): RFC 7252 binary packet
    codec, exact RFC 7641 §3.4 24-bit Observe ordering (fixed 128s rule)
    separate from representation freshness, Observe register/deregister, and
    DTLS-gated `Client`.
  - Submodule `wire.ble` (`net.ble`, `130600..130699`): live OS-permission and
    link-security-gated GATT `Adapter`, Bluetooth Core GATT bitmasks, untrusted
    LTV `Advertisement` parser, privacy-preserving `Peripheral`, and 16/128-bit
    `Uuid`.
  - Submodule `wire.threadmesh` (`net.thread`, `130700..130799`): certifiable
    mesh stack adapter `Network` with `CertificationPolicy`, monotonic-freshness
    `NodeInfo`, and zero-key-exposure opaque `DatasetRef` with non-zero digest
    check.
  - Submodule `wire.matter` (`net.matter`, `130800..130899`): `Fabric`
    (`fabric_id` + `root_ca_digest`), schema-versioned `Cluster`, trusted node
    ACL and attribute metadata registry, typed `AttributeValue`, and `Node`
    `read`/`write`/`invoke` (optional Thread dataset).
  - Submodule `wire.lorawan` (`net.lorawan`, `130900..130999`): exact `u64`
    sliding-window ppm `DutyCycleTracker`, opaque `SessionInfo`, FPort `1..223`
    `Reading`, and replay-protected `Client` with rejoin reset.
  - Submodule `wire.modbus` (`net.modbus`, `131000..131099`): standard poly
    `0xA001` `crc16_modbus`, RTU and TCP MBAP codecs, overlap-checked
    `RegisterMap` (`decode_register_value` with ABCD/CDAB and overflow check),
    RTU/TCP unit ID validation, and `has_protocol_authentication() == false`.
  - Submodule `wire.opcua` (`net.opcua`, `131100..131199`): live negotiated
    certificate verification (`CertVerificationMode`), strict `NodeRef` grammar,
    `DataValue` 32-bit `StatusCode` preservation, revised subscriptions, and
    u32-wrap-aware `Subscription` sequence gap tracking.
  - Submodule `wire.can` (`net.can`, `131200..131299`): ISO 11898-1 classic/FD
    `Frame` (including `new_rtr_frame` with `requested_dlc`) and DLC bijection,
    error-state `BusStatus`, split CANopen `.sync`/`.emcy` COB-IDs, and
    `is_safety_certified() == false`.
  - Submodule `wire.dds` (`net.dds`, `131300..131399`): OMG DDS RxO QoS law,
    registered typed `Topic`s, atomic multi-reader `DataWriter.write`, explicit
    `lost_samples`/`missed_deadlines`, and `is_durable() == false`.
  - Submodule `wire.discovery` (`net.discovery`, `131400..131499`): RFC 6763
    DNS-SD validation, `Resolver.fetch` with preserved query completeness
    metadata on cache hits, `withdraw` for TTL=0 goodbyes, and
    `.unverified_hint` trust boundary.
  - Submodule `wire.timesync` (`net.timesync`, `131500..131599`): protocol-bound
    `ClockDomain` (`ntp_v4->wall_utc`, `ptp_v2->tai_ptp`), overflow-checked
    4-timestamp `compute_offset`, and monotonic holdover `Synchronizer`.
