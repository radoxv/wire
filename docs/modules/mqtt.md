# Module `wire.mqtt`

- **V6 Surface:** `net.mqtt` (P1)
- **Import:** `import wire.mqtt`
- **Layer:** 2
- **Allowed runtime imports:** `wire`, `wire.messaging`, `base.context`, `base.errors`, `observe`, `security.identity`, `sync`
- **Error code range:** `130400..130499`

## Responsibility

MQTT 5.0 IoT messaging adapter providing an exact OASIS MQTT 5.0 Variable Byte
Integer codec, exact §3.3 `PUBLISH` wire-size accounting (fixed header + VBI +
topic/Topic Alias + Packet Identifier + Properties Length VBI + all §3.3.2.3
PUBLISH properties + payload), pre-allocation inbound fixed-header validation,
strict §4.7 topic name/filter validation and wildcard matching plus §4.8.2
`$share/{ShareName}/{filter}` shared subscriptions (with `$`-prefix isolation),
explicit QoS 0/1/2 semantics, bounded subscriptions/inflight limits, and
TLS/identity-gated `Client` over `MqttProviderRef`.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `130401` | `invalid_input` | Invalid `MqttLimits`, `ClientConfig`, `PublishProperties`, or `MqttProviderRef` |
| `err_uninitialized` | `130402` | `invalid_input` | Operation on zero-valued or destroyed `Client` |
| `err_invalid_topic` | `130403` | `invalid_input` | Malformed MQTT topic name, §4.7 topic filter, §4.8.2 `$share/` filter, or `omit_topic_name` without Topic Alias |
| `err_invalid_vbi` | `130404` | `corrupt` | VBI > `268_435_455`, > 4 bytes, truncated, non-canonical encoding, malformed fixed header, or PUBLISH Remaining Length > `max_vbi_value` |
| `err_buffer_too_small` | `130405` | `invalid_input` | Caller `dst` buffer too small in `encode_vbi_into` (left untouched) |
| `err_limit_exceeded` | `130406` | `limit_exceeded` | `max_remaining_bytes`, `max_packet_size`, topic/property bytes, `max_inflight`, or `max_subscriptions` ceiling exceeded |
| `err_tls_required` | `130407` | `conflict` | Plaintext `mqtt://` rejected under `PlaintextPolicy.forbid_plaintext` or strict TLS requested without provider TLS support |
| `err_not_connected` | `130408` | `closed` | Publish/subscribe/receive attempted while disconnected |
| `err_canceled` | `130409` | `canceled` | `bctx.Context` canceled |
| `err_deadline_exceeded` | `130410` | `timeout` | `bctx.Context` deadline exceeded |
| `err_invalid_identity` | `130411` | `invalid_input` | Uninitialized `security.identity.Identity` supplied to `connect` |
| `err_provider_failed` | `130412` | `unavailable` | Underlying `MqttProviderRef` failed |
| `err_not_supported` | `130413` | `unsupported` | Provider does not support `publish_checked` or OASIS §4.8.2 shared subscriptions |

## Public Types & Functions

- Constants: `pub const max_vbi_value = u32(268_435_455)`, `pub const max_mqtt_topic_bytes = 65_535`, `pub const max_mqtt_packet_bytes = u32(268_435_460)`.
- `pub fn qos_2_guarantees_exactly_once_effects() bool` (always `false`)
- Enums (`.unset` first): `Qos`, `PacketType`, `PlaintextPolicy`, `KeepAliveMode`, `PayloadFormat`.
- VBI & wire-size accounting (`mqtt/publish_size.v`): `vbi_encoded_len`, `encode_vbi_into`, `decode_vbi`, `UserProperty`, `PublishProperties`, `PublishSize`, `PublishReceipt`, `InboundPacketHeader`, `compute_publish_size`, `publish_properties_wire_len`, `publish_wire_size`, `check_publish_size`, `validate_inbound_fixed_header`.
- Topic & shared-subscription filters (`mqtt/mqtt.v`, `mqtt/shared_filter.v`): `validate_topic_name`, `validate_topic_filter`, `topic_matches`, `SharedFilter` (`is_valid`, `matches_topic`, `destroy`), `is_shared_filter`, `validate_shared_filter`, `parse_shared_filter`.
- Session & provider types: `MqttLimits` (`max_remaining_bytes`, `max_topic_bytes`, `max_inflight`, `max_subscriptions`, optional `max_packet_size`, `validate() !`, `effective_max_packet_size() !u64`), `ClientConfig` (`validate() !`), `Message` (`new_message`, `wire_size() !PublishSize`, `validate(limits) !`, `destroy()`), `Subscription` (`destroy()`), `MqttProviderRef` (`validate() !`, callbacks: `MqttConnectFn`, `MqttSubscribeFn`, `MqttUnsubscribeFn`, `MqttPublishFn`, `MqttReceiveFn`, `MqttDisconnectFn`, optional `CheckedPublishFn` via `publish_checked_fn`, optional `supports_shared_subs`).
- `Client` (`new_client`, `connect`, `subscribe`, `unsubscribe`, `publish`, `publish_checked`, `receive`, `next_reconnect_delay_ns`, `disconnect`, `is_connected`, `subscription_count`, `inflight_count`, `supports_checked_publish`, `supports_shared_subscriptions`, `destroy`).

## Invariants & Boundaries

- Provider errors in the terminal TLS range of `wire` are preserved.
  See the [TLS adapter contract](../tls-adapters.md).

- Exact `PUBLISH` wire accounting uses checked `u64` arithmetic: `remaining = 2 + T + I + vbi(P) + P + D` (`I = 0` for QoS 0, `2` for QoS 1/2; `vbi(0) = 1`; `T = 0` on the wire only when `topic_alias > 0 && omit_topic_name == true`, while logical `msg.topic` remains non-empty and the 3-byte Topic Alias property is counted in `P`), and `total = 1 + vbi(remaining) + remaining <= 268_435_460`.
- Outbound `Client.publish_checked` rejects non-empty `props.subscription_ids` per OASIS §3.3.2.3.8, enforces `max_inflight` across QoS 1/2 publishes until protocol completion (`PUBACK`/`PUBCOMP`) without holding `Client.mtx` across provider callbacks, enforces MQTT 5.0 §2.2.1 Packet Identifier presence/absence (reporting provider-contract violations via `130412` where transmission outcome is indeterminate), and preserves provider `130404`/`130406`/`130409`/`130410`/`130413`/`130408` errors (as do `Client.publish` and `Client.receive`). Legacy `Client.publish` shares `max_inflight` accounting over callback duration unless its `MqttPublishFn` also blocks until protocol completion.
- Providers implementing `MqttReceiveFn` MUST call `validate_inbound_fixed_header` on the complete fixed header (2..5 bytes) before allocating the body buffer; `Client.receive` preserves `130404`/`130406` and runs a fail-closed lower-bound re-check on the returned `Message` (destroying it on rejection).
- Wildcard filters `#` and `+/...` — both standalone and as the inner filter of `$share/{ShareName}/{filter}` — never match `$`-prefixed topics (MQTT 5.0 §4.7.2 & §4.8.2). `Client.subscribe` validates `$share/` syntax and `supports_shared_subs` before reserving `max_subscriptions` slots and preserves the full shared filter string for deduplication, QoS updates, and `unsubscribe`.
- `Qos.exactly_once_protocol_2` governs MQTT protocol packet exchange only; application side-effects still require caller idempotency (`qos_2_guarantees_exactly_once_effects() == false`).
