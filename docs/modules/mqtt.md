# Module `wire.mqtt`

- **V6 Surface:** `net.mqtt` (P1)
- **Import:** `import wire.mqtt`
- **Layer:** 2
- **Allowed runtime imports:** `wire`, `wire.messaging`, `base.context`, `base.errors`, `observe`, `security.identity`, `sync`
- **Error code range:** `130400..130499`

## Responsibility

MQTT 5.0 IoT messaging adapter providing an exact OASIS MQTT 5.0 Variable Byte
Integer codec, strict §4.7 topic name/filter validation and wildcard matching
(including `$`-prefix isolation), explicit QoS 0/1/2 semantics, bounded
subscriptions/inflight limits, and TLS/identity-gated `Client` over
`MqttProviderRef`.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `130401` | `invalid_input` | Invalid `MqttLimits`, `ClientConfig`, or `MqttProviderRef` |
| `err_uninitialized` | `130402` | `invalid_input` | Operation on zero-valued or destroyed `Client` |
| `err_invalid_topic` | `130403` | `invalid_input` | Malformed MQTT topic name or topic filter per MQTT 5.0 §4.7 |
| `err_invalid_vbi` | `130404` | `corrupt` | VBI > `268_435_455`, > 4 bytes, truncated, or non-canonical encoding |
| `err_buffer_too_small` | `130405` | `invalid_input` | Caller `dst` buffer too small in `encode_vbi_into` (left untouched) |
| `err_limit_exceeded` | `130406` | `limit_exceeded` | Packet size, topic bytes, inflight, or subscription ceiling exceeded |
| `err_tls_required` | `130407` | `conflict` | Plaintext `mqtt://` rejected when `allow_plaintext_mqtt == false` |
| `err_not_connected` | `130408` | `closed` | Publish/subscribe/receive attempted while disconnected |
| `err_canceled` | `130409` | `canceled` | `bctx.Context` canceled |
| `err_deadline_exceeded` | `130410` | `timeout` | `bctx.Context` deadline exceeded |
| `err_invalid_identity` | `130411` | `invalid_input` | Uninitialized `security.identity.Identity` supplied to `connect` |
| `err_provider_failed` | `130412` | `unavailable` | Underlying `MqttProviderRef` failed |

## Public Types & Functions

- `pub const max_vbi_value = u32(268_435_455)` and `pub const max_mqtt_topic_bytes = 65_535`
- `pub fn qos_2_guarantees_exactly_once_effects() bool` (always `false`)
- Enums (`.unset` first): `Qos`, `PacketType`, `PlaintextPolicy`, `KeepAliveMode`.
- `encode_vbi_into(value u32, mut dst []u8) !int`, `decode_vbi(src []u8) !(u32, int)`.
- `validate_topic_name(topic string, max_bytes int) !`, `validate_topic_filter(filter string, max_bytes int) !`, `topic_matches(filter string, topic string) !bool`.
- `MqttLimits` (`validate() !`), `ClientConfig` (`validate() !`), `Message` (`new_message`, `validate(limits) !`, `destroy()`), `Subscription` (`destroy()`), `MqttProviderRef` (`validate() !`, callbacks: `MqttConnectFn`, `MqttSubscribeFn`, `MqttUnsubscribeFn`, `MqttPublishFn`, `MqttReceiveFn`, `MqttDisconnectFn`).
- `Client` (`new_client`, `connect`, `subscribe`, `unsubscribe`, `publish`, `receive`, `next_reconnect_delay_ns`, `disconnect`, `is_connected`, `subscription_count`, `destroy`).

## Invariants & Boundaries

- Wildcard filters `#` and `+/...` never match `$`-prefixed topics (MQTT 5.0 §4.7.2).
- `Qos.exactly_once_protocol_2` governs MQTT protocol packet exchange only; application side-effects still require caller idempotency (`qos_2_guarantees_exactly_once_effects() == false`).
