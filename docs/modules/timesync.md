# Module `wire.timesync`

- **V6 Surface:** `net.timesync` (P1)
- **Import:** `import wire.timesync`
- **Layer:** 1
- **Allowed runtime imports:** `wire`, `base.clock`, `base.context`, `base.errors`, `memory`, `observe`, `sync`
- **Error code range:** `131500..131599`

## Responsibility

Distributed time synchronization (NTP v4 / PTP v2) adapter enforcing exact
overflow-checked 4-timestamp offset, round-trip delay, and uncertainty
calculation, strict separation between civil/TAI epochs (`ClockDomain.wall_utc`,
`ClockDomain.tai_ptp`) and local monotonic clocks, max-step guardrails, and
monotonic holdover/degradation state tracking in `Synchronizer`.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `131501` | `invalid_input` | Invalid `SyncConfig` or `TimesyncProviderRef` |
| `err_uninitialized` | `131502` | `invalid_input` | Operation on zero-valued or destroyed `Synchronizer` |
| `err_invalid_sample` | `131503` | `invalid_input` | Unset protocol/domain, empty source, invalid stratum, or `t4 < t1` / `t3 < t2` |
| `err_negative_rtt` | `131504` | `corrupt` | Server residency `(t3 - t2)` exceeded client span `(t4 - t1)` |
| `err_overflow` | `131505` | `invalid_input` | Signed 64-bit arithmetic overflow during offset/RTT calculation |
| `err_step_exceeded` | `131506` | `conflict` | Computed `|offset_ns|` exceeded `SyncConfig.max_step_ns` (state unchanged) |
| `err_domain_mismatch` | `131507` | `conflict` | Sample protocol or `ClockDomain` disagrees with `SyncConfig` |
| `err_uncertainty_exceeded` | `131508` | `conflict` | Sample uncertainty exceeded `SyncConfig.max_uncertainty_ns` |
| `err_canceled` | `131509` | `canceled` | `bctx.Context` canceled |
| `err_deadline_exceeded` | `131510` | `timeout` | `bctx.Context` deadline exceeded |
| `err_provider_failed` | `131511` | `unavailable` | Underlying NTP/PTP provider failed |

## Public Types & Functions

- Enums (`.unset` first): `SyncProtocol`, `ClockDomain`, `SyncQuality`.
- `TimeSample` (`new_time_sample`, `validate() !`, `destroy()`), `ClockOffset`, `compute_offset(sample &TimeSample) !ClockOffset`.
- `SyncStatus` (`is_synchronized() bool`).
- `SyncConfig` (`validate() !` enforces `ntp_v4 -> wall_utc`, `ptp_v2 -> tai_ptp`), `TimesyncProviderRef` (`TimesyncPollFn`, `validate() !`), `Synchronizer` (`new_synchronizer`, `poll`, `ingest_sample`, `status`, `destroy`).

## Invariants & Boundaries

- `compute_offset` calculates exact checked `offset_ns = ((t2 - t1) + (t3 - t4)) / 2`, `rtt_ns = (t4 - t1) - (t3 - t2)`, and `uncertainty_ns = rtt_ns / 2 + root_dispersion_ns` without floating-point drift or signed overflow.
- Holdover elapsed time is always measured on `ClockRef.now_mono_ns()`, never by subtracting wall-clock timestamps.
- `wire.timesync` never steps the OS system clock automatically; it exposes signed `ClockOffset` and `SyncStatus` for explicit policy application.
