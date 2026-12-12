# Module `wire.discovery`

- **V6 Surface:** `net.discovery` (P2)
- **Import:** `import wire.discovery`
- **Layer:** 1
- **Allowed runtime imports:** `wire`, `base.context`, `base.errors`, `observe`, `sync`
- **Error code range:** `131400..131499`

## Responsibility

mDNS / DNS-SD service discovery adapter enforcing RFC 6763 service type
validation, bounded cache storage with monotonic TTL expiration, explicit
partial-result and provider-error disclosure, and strict non-authentication
semantics (`DiscoveryTrust.unverified_hint`, `authenticates_identity() == false`).

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `131401` | `invalid_input` | Invalid `CacheConfig` or `DiscoveryProviderRef` |
| `err_uninitialized` | `131402` | `invalid_input` | Operation on zero-valued or destroyed `Resolver` or `Service` |
| `err_invalid_service_type` | `131403` | `invalid_input` | Service type fails RFC 6763 `_name._tcp` / `_name._udp` syntax |
| `err_invalid_record` | `131404` | `corrupt` | Provider returned empty host, port 0, zero TTL, or control bytes |
| `err_limit_exceeded` | `131405` | `limit_exceeded` | Name length or query budget exceeded |
| `err_canceled` | `131406` | `canceled` | `bctx.Context` canceled |
| `err_deadline_exceeded` | `131407` | `timeout` | `bctx.Context` deadline exceeded |
| `err_provider_failed` | `131408` | `unavailable` | Discovery provider failed with zero usable results |

## Public Types & Functions

- `pub fn authenticates_identity() bool` (always `false`)
- Enums: `DiscoveryTrust` (`.unset`, `.unverified_hint` — deliberately no `.trusted`), `ServiceKind`.
- `is_valid_service_type(service_type string) bool`.
- `Service` (`new_service`, `validate(max_name_bytes int) !`, `is_expired(now_mono_ns u64) bool`, `destroy()`), `service_to_untrusted_endpoint(s &Service, scheme string) !wire.Endpoint`.
- `DiscoveryResult` (`new_discovery_result`, `destroy()`), `CacheConfig` (`validate() !`), `DiscoveryProviderRef` (`DiscoveryQueryFn`, `validate() !`).
- `Resolver` (`new_resolver`, `fetch`, `withdraw`, `evict_expired`, `cached_len`, `authenticates_identity`, `destroy`).

## Invariants & Boundaries

- mDNS/DNS-SD responses are unauthenticated multicast/LAN hints; callers must verify TLS certificates or application identity separately before trusting any discovered `wire.Endpoint`.
- TTL values returned by providers are clamped to `CacheConfig.max_ttl_sec` and expired using monotonic time (`ClockRef.now_mono_ns()`).
