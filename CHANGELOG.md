# Changelog

All notable changes to `radoxv/wire` are documented in this file.

## [Unreleased]

- Add a fail-closed Linux CI gate requiring 65% line coverage per executable library source file.

## 0.3.3

- Encode wire envelopes directly into caller buffers, preserve atomic provider reads, and update vlint, DRIFT, and shared workflows.
## 0.3.2

- **TLS adapters (`wire`, `wire.http`, `wire.rpc`, `wire.mqtt`, `wire.coap`):**
  preserve terminal peer verification, trust-store, and policy capability errors.
  HTTP skips retries on these errors on every redirect hop. Centralize owned
  `TlsPolicy` copies and document the fail-closed adapter contract.
- **Tooling (`vlint.toml`):** enable `vlint 0.3.6` rules `mem-spawn-stack-addr-leak = "error"` (`vlang/v#35004`) and `mem-uninit-voidptr-hazard = "warn"` (76/76 rules).
- **CI (`v_deps`):** sync pinned dependency refs to v0.2.2 (storage), v0.4.2 (bench), v0.4.0 (inspect).
- Bump `tools/drift/cli-version` to `0.16.2` and enable `vlint 0.3.5` (74 rules: `build-prod-lto-perf`, `mem-unsafe-mut-alias-hazard`).

## 0.3.1
- **Hardening (`wire`, `wire.http`, `wire.coap`, `wire.ble`, `wire.opcua`, `wire.discovery`, `wire.can`, `wire.modbus`, `wire.timesync`, `wire.messaging`):**
  - `wire.http`: deep-clone `cfg.tls.trust_store_id` (fixing a `-gc none` heap-use-after-free when callers free dynamic TLS config strings before `Client.send`) and `transport.name` in `http.new_client` with matching teardown in `Client.destroy`; enforce `parse_content_length` in `validate_header_set` (closing malformed, comma-smuggled, and `u64`-overflowing `Content-Length` headers on responses), enforce method/status-aware `Content-Length` agreement on buffered responses and error-atomic `Content-Length` bounds on streaming `Response.read_body_into` reads (preserving bodyless `HEAD`/`1xx`/`204`/`304` semantics), strip body-describing headers (`Transfer-Encoding`, `Content-Encoding`, `Content-Language`, `Content-Location`, `Trailer`) on `303 See Other` rewrites, and fail closed on `nil` `Request` pointers in `Client.send` and `Server.dispatch`.
  - `wire`: make `is_secure_scheme_name` ASCII case-insensitive as documented, reject `[`, `]`, and `\` delimiters in non-IPv6 URI hosts in `parse_endpoint`, and fail closed on `nil` capability pointers in `Endpoint.authorize_egress`.
  - `wire.opcua`: reject `.none_insecure` `TrustPolicy` on secure endpoint schemes (`opc.tls://`), enforce `revised_lifetime_count >= 3 * revised_max_keep_alive_count` on server-revised subscriptions with best-effort `unsubscribe_fn` rollback for rejected non-zero subscription IDs, and fail closed on `nil` `NodeRef` in `Client.read`.
  - `wire.coap`: fail closed with `err_malformed_packet` if a transport returns a `Response` with `msg_type == .unset` (destroying owned buffers), and validate token length before advancing `next_msg_id` in `Client.get` and `Client.observe`.
  - `wire.ble`: reject non-zero trailing bytes after a `0x00` BLE advertisement length terminator per Bluetooth Core Spec Vol 3 Part C §11.
  - `wire.discovery`, `wire.can`, `wire.modbus`, `wire.timesync`: align discovery host bracket/backslash validation with `wire.parse_endpoint` and fail closed on `nil` pointer inputs (`Service`, `Frame`, `RegisterMap`, `TimeSample`).
  - `wire.messaging`: synchronize `routed_rebal_worker` startup and deterministic in-flight rebalance overlap (`live_rebal_ok > 0`) with an independent delivery-progress watchdog in `messaging/messaging_test.v` to prevent scheduling flakes on `assert ra.rebal_ok > 0` under CPU contention while proving live concurrent rebalance.

## 0.3.0

- **`wire.messaging` (`messaging/rendezvous.v`, `messaging/messaging.v`):**
  - Add deterministic versioned Weighted Rendezvous Hashing (HRW)
    (`RendezvousRouter`, `HashVersion`, `RebalancePhase`, `RouterConfig`,
    `RouterNode`, `RouteTarget`, `RouteLease`, `RebalanceStatus`,
    `new_rendezvous_router`) with explicit strictly-positive `u32` weights,
    overflow-checked `u64` total weight, single-pass Aumasson-Bernstein
    SipHash-2-4-128 key/node hashing + 128-bit `wymix`, pure-integer Q6.56
    `-ln(U)` scoring (zero `libm` / zero floating-point variance across Linux
    and Windows MinGW), exact monotone `(1 - U) <= -ln(U)` lower-bound
    early-rejection filter, and 128-bit cross-multiplied comparison with
    lexicographical `node_id` tie-breaking.
  - Add zero-allocation routing (`RendezvousRouter.route`,
    `RendezvousRouter.route_into`, `RendezvousRouter.node_id_into`,
    `RendezvousRouter.node_weight`) and epoch-versioned topology transitions
    (`begin_rebalance`, `add_node`, `remove_node`, `set_weight`) that never mix
    config `epoch` into hashed score material, preserving exact `O(1/N)`
    minimal key disruption (`moved_fraction ≈ w_changed / sum(w)`).
  - Add explicit epoch/drain per-key FIFO ownership transition protocol
    (`RendezvousRouter.acquire_key`, ABA-safe `RouteLease.lease_id`-bound
    `RendezvousRouter.release_key`, `RendezvousRouter.revoke_consumer_leases`,
    epoch-checked `RendezvousRouter.node_id_into`, `RendezvousRouter.status`,
    `RendezvousRouter.inflight_count`) and opt-in broker integration
    (`Broker.enable_rendezvous_routing`, `Broker.rebalance_routing`,
    `Broker.routing_status`, `Broker.route_key_into`) preventing concurrent
    dual-owner key delivery (including under `.none_ordered`), preserving
    `.total_fifo` head-of-topic ordering, and guaranteeing strict
    `.per_key_fifo` delivery across rebalance `ack`, `nack`, monotonic
    `redeliver_expired`, and `close` drain paths.
  - Add disjoint stable error codes `err_buffer_too_small (130313)`,
    `err_router_empty (130314)`, `err_duplicate_node (130315)`,
    `err_node_not_found (130316)`, `err_rebalance_in_progress (130317)`,
    `err_key_draining (130318)`, and `err_route_mismatch (130319)`.
- **Verification & Assurance:**
  - Add SipHash-2-4-128 golden vectors, cross-platform KAT vectors, Q6.56
    `-ln(U)` differential oracle and lower-bound filter exactness proofs,
    1:2:4:8 chi-squared proportional load balance & minimal-disruption laws vs modulo-hash baseline, and a 300-step
    stateful `.per_key_fifo` rebalance model oracle in
    `messaging/messaging_laws_test.v`.
  - Add unit, error-atomicity, drain-path, and concurrent multi-thread TSan/LSan
    rebalance stress tests in `messaging/messaging_test.v`.
  - Extend `.drift/contracts/wire-messaging.toml` (+8 additive cases; 16
    contracts / 160 cases total) and update `examples/basic/main.v` and
    `Makefile` `ext-probe`.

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
