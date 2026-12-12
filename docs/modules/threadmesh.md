# Module `wire.threadmesh`

- **V6 Surface:** `net.thread` (P2)
- **Import:** `import wire.threadmesh`
- **Layer:** 1
- **Allowed runtime imports:** `wire`, `base.context`, `base.errors`, `inspect`, `memory`, `observe`, `security.identity`, `sync`
- **Error code range:** `130700..130799`

> Named `threadmesh` (instead of `thread`) to avoid V 0.5.3 parser/`v fmt`
> collisions with V's built-in `thread` type keyword in module-qualified types
> such as `&threadmesh.DatasetRef`.

## Responsibility

Adapter boundary for certifiable Thread IPv6 mesh stacks (e.g. OpenThread).
Enforces IEEE 802.15.4 channel bounds (`11..26`), keeps operational dataset
credentials behind an opaque `DatasetRef` that never exposes raw master keys or
PSKc, and tracks observed `NodeInfo` role with monotonic freshness.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `130701` | `invalid_input` | Invalid `NetworkConfig` or `ThreadProviderRef` |
| `err_uninitialized` | `130702` | `invalid_input` | Operation on zero-valued or destroyed `Network` or `DatasetRef` |
| `err_invalid_dataset` | `130703` | `invalid_input` | Invalid IEEE 802.15.4 channel (not `11..26`), zero PAN ID, empty ID/name, or zero `key_digest` |
| `err_uncertified_stack` | `130704` | `conflict` | Provider reports `is_certified_stack == false` while `require_certified_stack == true` |
| `err_invalid_state` | `130705` | `conflict` | Operation invalid in current `NetworkState` |
| `err_stale_status` | `130706` | `timeout` | Observed `NodeInfo` exceeds `max_status_age_ns` |
| `err_canceled` | `130707` | `canceled` | `bctx.Context` canceled |
| `err_deadline_exceeded` | `130708` | `timeout` | `bctx.Context` deadline exceeded |
| `err_provider_failed` | `130709` | `unavailable` | Underlying Thread stack provider failed |

## Public Types & Functions

- `pub fn implements_mesh_routing() bool` (always `false`)
- Enums (`.unset` first): `DeviceRole`, `NetworkState`, `CertificationPolicy`.
- `DatasetRef`: `new_dataset_ref`, `validate() !` (checks non-zero digest bytes and safe UTF-8), `exposes_raw_key_material() bool` (always `false`), `destroy()`.
- `NodeInfo`: `validate() !`, `is_fresh(now_mono_ns u64, max_age_ns u64) bool`.
- `NetworkConfig`, `ThreadProviderRef` (`ThreadAttachFn`, `ThreadStatusFn`, `ThreadDetachFn`), `Network` (`new_network`, `attach`, `status`, `detach`, `state`, `destroy`).

## Invariants & Boundaries

- `wire.threadmesh` never implements Thread MLE/mesh routing or raw key derivation; it strictly wraps an external stack via `ThreadProviderRef`.
- `DatasetRef` holds only opaque dataset identity and a digest reference (`key_digest`), never raw network keys.
