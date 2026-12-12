# Module `wire.lorawan`

- **V6 Surface:** `net.lorawan` (P2)
- **Import:** `import wire.lorawan`
- **Layer:** 1
- **Allowed runtime imports:** `wire`, `base.context`, `base.errors`, `observe`, `security.identity`, `sync`
- **Error code range:** `130900..130999`

## Responsibility

LoRaWAN adapter enforcing regional band limits (`EU868`, `US915`, `AS923`,
`AU915`), exact integer ppm sliding-window duty-cycle airtime accounting
(`DutyCycleTracker`), opaque session metadata without raw AppSKey/NwkSKey
exposure (`SessionInfo`), FPort validation (`1..223`), and monotonic
frame-counter replay protection (`Reading` & `Client`).

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `130901` | `invalid_input` | Invalid `DeviceRef`, `DutyCycleConfig`, `ClientConfig`, or `LorawanProviderRef` |
| `err_uninitialized` | `130902` | `invalid_input` | Operation on zero-valued or destroyed `DutyCycleTracker` or `Client` |
| `err_duty_cycle_exceeded` | `130903` | `limit_exceeded` | Requested airtime would exceed regional duty-cycle ceiling (state unchanged) |
| `err_invalid_fport` | `130904` | `invalid_input` | Application FPort outside `1..223` (`0` = MAC, `224..255` reserved) |
| `err_limit_exceeded` | `130905` | `limit_exceeded` | Payload exceeds regional `max_payload_bytes` or airtime exceeds `max_airtime_ms` |
| `err_session_inactive` | `130906` | `conflict` | Session is `.unjoined`, `.expired`, or `.revoked` |
| `err_replay_detected` | `130907` | `conflict` | Incoming frame counter `fcnt <= last_rx_fcnt` |
| `err_canceled` | `130908` | `canceled` | `bctx.Context` canceled |
| `err_deadline_exceeded` | `130909` | `timeout` | `bctx.Context` deadline exceeded |
| `err_provider_failed` | `130910` | `unavailable` | Underlying LoRaWAN radio/network-server provider failed |

## Public Types & Functions

- `pub fn max_regional_duty_cycle_ppm(region Region) u32` and `pub fn is_regulatory_certified() bool` (always `false`)
- Enums (`.unset` first): `Region`, `DeviceClass`, `SessionStatus`.
- `DeviceRef` (`validate() !`), `SessionInfo` (`new_session_info`, `exposes_raw_session_keys() bool` always `false`, `is_expired(now_unix_sec i64) bool`, `destroy()`), `Reading` (`new_reading`, `validate(max_payload int) !`, `destroy()`).
- `DutyCycleConfig` (`validate() !`, `window_ns <= 24h`), `DutyCycleTracker` (`new_duty_cycle_tracker`, `can_transmit`, `record_tx`, `remaining_airtime_ms() u64`, `destroy`).
- `ClientConfig`, `LorawanProviderRef` (`LorawanStatusFn`, `LorawanUplinkFn`, `LorawanRecvFn`), `Client` (`new_client`, `status`, `uplink`, `receive_reading`, `reset_session_replay`, `remaining_airtime_ms() !u64`, `destroy`).

## Invariants & Boundaries

- Key derivation and AES-CMAC/CTR MIC processing are delegated to `LorawanProviderRef`; `SessionInfo` never holds raw session keys.
- `DutyCycleTracker` enforces exact integer ppm ceilings over monotonic time and rejects oversized transmissions atomically.
