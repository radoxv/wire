# Changelog

All notable changes to `radoxv/wire` are documented in this file.

## [Unreleased]

## 0.2.0

- **`wire.mqtt` (`mqtt/publish_size.v`, `mqtt/mqtt.v`):**
  - Add exact OASIS MQTT 5.0 §3.3 `PUBLISH` wire-size accounting (`PublishSize`,
    `PublishProperties`, `PayloadFormat`, `UserProperty`, `PublishReceipt`,
    `vbi_encoded_len`, `compute_publish_size`, `publish_properties_wire_len`,
    `publish_wire_size`, `check_publish_size`, `Message.wire_size`) covering the
    1-byte fixed header, 1..4-byte Remaining Length VBI, `2 + T` Topic Name (or
    `T = 0` with valid non-zero Topic Alias + 3-byte property), QoS 1/2 2-byte
    Packet Identifier, Properties Length VBI, all 8 OASIS §3.3.2.3 PUBLISH
    properties, and payload using overflow-checked `u64` arithmetic.
  - Add optional `MqttLimits.max_packet_size` (`effective_max_packet_size()`)
    and `max_mqtt_packet_bytes` (`268_435_460`), and enforce full `PUBLISH`
    wire size (not payload alone) in `Message.validate`, `Client.publish`,
    `Client.publish_checked`, and `Client.receive`.
  - Add opt-in `CheckedPublishFn` (`MqttProviderRef.publish_checked_fn`),
    `Client.publish_checked`, `Client.inflight_count`,
    `Client.supports_checked_publish`, `Client.supports_shared_subscriptions`,
    and `err_not_supported = 130413`, copying all new provider fields explicitly
    in `new_client`.
  - Enforce `MqttLimits.max_inflight` across QoS 1/2 `publish_checked` calls
    until protocol completion (`PUBACK`/`PUBCOMP`) — and across legacy
    `Client.publish` callback lifetimes — with session-generation isolation on
    `disconnect()`/`connect()` (protecting inflight and subscription state)
    without holding `Client.mtx` across provider callbacks.
  - Add pre-allocation inbound fixed-header validation
    (`InboundPacketHeader`, `validate_inbound_fixed_header`, zero-slice and
    TSan-safe on shared buffers) and preserve provider
    `err_invalid_vbi (130404)`, `err_limit_exceeded (130406)`,
    `err_canceled (130409)`, `err_deadline_exceeded (130410)`,
    `err_not_supported (130413)`, and `err_not_connected (130408)` across
    `Client.publish_checked`, `Client.publish`, and `Client.receive` (where
    `Client.receive` also runs a fail-closed lower-bound re-check on the
    returned `Message`).
- **Behaviour notes for `0.1.1` callers:**
  - `Message.validate` now accounts for full `PUBLISH` wire length rather than
    payload length alone.
  - `Client.subscribe` and `Client.unsubscribe` now validate `$share/` syntax
    per OASIS §4.8.2 and fail closed with `err_not_supported (130413)` unless
    `MqttProviderRef.supports_shared_subs` is explicitly set to `true`.
  - Legacy `Client.publish` now shares `MqttLimits.max_inflight` enforcement
    for concurrent QoS 1/2 publications (`err_limit_exceeded = 130406`).
- **`wire.mqtt` (`mqtt/shared_filter.v`):**
  - Add OASIS MQTT 5.0 §4.8.2 shared subscription parsing, validation, and
    `$`-prefix isolation (`SharedFilter`, `is_shared_filter`,
    `validate_shared_filter`, `parse_shared_filter`, `SharedFilter.is_valid`,
    `SharedFilter.matches_topic`, `SharedFilter.destroy`).
  - Integrate `$share/{ShareName}/{filter}` rules into `validate_topic_filter`,
    `topic_matches`, `Client.subscribe`, and `Client.unsubscribe`, validating
    syntax and `MqttProviderRef.supports_shared_subs` fail-closed before
    reserving `max_subscriptions` slots and preserving full filter identity on
    deduplication, QoS update, and unsubscribe.
- **CI, Release & Assurance:**
  - Add full MQTT 5.0 `PUBLISH` wire-encoder differential oracle and §4.8.2
    `$share/` law suite in `mqtt/mqtt_laws_test.v`, plus concurrent TSan tests
    for `max_inflight` and `$share/` `pending_subs` rollback in `mqtt/mqtt_test.v`.
  - Extend `.drift/contracts/wire-mqtt.toml` (+8 cases, 16 contracts / 152 cases
    total), update CI `v_deps` pins, and enable `attach_drift_evidence: true` in
    `.github/workflows/release.yml`.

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
