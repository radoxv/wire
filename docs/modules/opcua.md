# Module `wire.opcua`

- **V6 Surface:** `net.opcua` (P2)
- **Import:** `import wire.opcua`
- **Layer:** 1
- **Allowed runtime imports:** `wire`, `base.context`, `base.errors`, `codec.schema`, `inspect`, `observe`, `security.identity`, `sync`
- **Error code range:** `131100..131199`

## Responsibility

OPC UA industrial interoperability adapter enforcing explicit certificate
pinning and security mode (`TrustPolicy` rejects `.none_insecure` by default),
namespace-scoped `NodeRef`, `DataValue` preserving full 32-bit OPC UA
`StatusCode` severity plus source/server timestamps, and sequence-checked
`Subscription` over `OpcuaProviderRef`.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `131101` | `invalid_input` | Invalid `TrustPolicy`, `ClientConfig`, `SubscriptionConfig`, or `OpcuaProviderRef` |
| `err_uninitialized` | `131102` | `invalid_input` | Operation on zero-valued or destroyed `Client`, `NodeRef`, or `Subscription` |
| `err_invalid_node` | `131103` | `invalid_input` | Empty namespace URI, `.unset` kind, or empty string identifier |
| `err_insecure_policy` | `131104` | `conflict` | `.none_insecure` mode without `allow_insecure_none == true` or missing pinned cert digest |
| `err_cert_mismatch` | `131105` | `conflict` | Server certificate SHA-256 digest does not match `TrustPolicy.server_cert_sha256` |
| `err_limit_exceeded` | `131106` | `limit_exceeded` | DataValue payload or subscription cap exceeded |
| `err_buffer_too_small` | `131107` | `invalid_input` | Caller `dst` buffer too small in `NodeRef.format_into` (left untouched) |
| `err_invalid_sequence` | `131108` | `invalid_input` | Zero notification sequence number |
| `err_canceled` | `131109` | `canceled` | `bctx.Context` canceled |
| `err_deadline_exceeded` | `131110` | `timeout` | `bctx.Context` deadline exceeded |
| `err_provider_failed` | `131111` | `unavailable` | Underlying OPC UA stack provider failed |
| `err_not_connected` | `131112` | `closed` | Operation attempted before verified `Client.connect()` or after `close()` |

## Public Types & Functions

- Enums (`.unset` first): `SecurityMode`, `SecurityPolicy`, `CertVerificationMode`, `NodeIdKind`, `StatusSeverity`, `NotificationOrder`.
- `status_severity(code u32) StatusSeverity`.
- `NodeRef` (`validate() !`, `format_into(mut dst []u8) !int`, `destroy()`).
- `DataValue` (`new_data_value`, `severity() StatusSeverity`, `is_good() bool`, `destroy()`).
- `TrustPolicy` (`validate() !`, `verify_server_cert(actual inspect.Digest) !`).
- `SubscriptionConfig`, `RevisedSubscription`, `Subscription` (`record_notification(seq u32) !NotificationOrder`, `missed_count() u64`, `destroy()`).
- `ClientConfig`, `OpcuaProviderRef` (`OpcuaConnectFn`, `OpcuaReadFn`, `OpcuaSubscribeFn`, `OpcuaUnsubscribeFn`, `OpcuaCloseFn`), `Client` (`new_client`, `connect`, `read`, `subscribe`, `unsubscribe`, `close`, `is_connected`, `destroy`).

## Invariants & Boundaries

- `ClientConfig.validate` forbids `.none_insecure` `TrustPolicy` on secure endpoint schemes (`opc.tls://`), and `Client.subscribe` enforces `revised_lifetime_count >= 3 * revised_max_keep_alive_count` on server-revised subscriptions (compensating rejected non-zero subscription IDs via `unsubscribe_fn`).
- `DataValue` never coerces `.uncertain` or `.bad` OPC UA status codes into silent zero values; callers inspect `severity()` / `is_good()`.
- `Subscription.record_notification` explicitly classifies `.in_order`, `.duplicate_or_stale`, and `.gap_detected` and accumulates missed sequence counts.
