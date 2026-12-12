# Module `wire.ble`

- **V6 Surface:** `net.ble` (P2)
- **Import:** `import wire.ble`
- **Layer:** 1
- **Allowed runtime imports:** `wire`, `base.context`, `base.errors`, `embedded.hal`, `observe`, `sync`
- **Error code range:** `130600..130699`

## Responsibility

Bluetooth Low Energy (BLE) adapter boundary enforcing explicit OS permission
checks, privacy-preserving peripheral identity (never assuming rotating RPA/NRPA
addresses are stable), bounded untrusted LTV advertisement parsing with
monotonic freshness, and GATT characteristic property/security checks over
`BleProviderRef`.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `130601` | `invalid_input` | Invalid `AdapterConfig` or `BleProviderRef` |
| `err_uninitialized` | `130602` | `invalid_input` | Operation on zero-valued or destroyed `Adapter` |
| `err_permission_denied` | `130603` | `conflict` | OS Bluetooth permission is not `.granted` |
| `err_invalid_uuid` | `130604` | `invalid_input` | Malformed 16-bit or 128-bit UUID string |
| `err_malformed_advertisement` | `130605` | `corrupt` | Truncated AD length, zero-type field, or oversized payload |
| `err_limit_exceeded` | `130606` | `limit_exceeded` | MTU/value length or peripheral scan limit exceeded |
| `err_property_denied` | `130607` | `conflict` | GATT characteristic lacks required read/write property or security level |
| `err_buffer_too_small` | `130608` | `invalid_input` | Caller `dst` buffer too small in `*_into` (left untouched) |
| `err_canceled` | `130609` | `canceled` | `bctx.Context` canceled |
| `err_deadline_exceeded` | `130610` | `timeout` | `bctx.Context` deadline exceeded |
| `err_provider_failed` | `130611` | `unavailable` | Underlying OS BLE stack provider failed |

## Public Types & Functions

- `pub fn assumes_stable_address() bool` (always `false`)
- `pub fn has_builtin_ble_stack() bool` (always `false`)
- Standard Bluetooth Core GATT property bitmask constants: `prop_broadcast = 0x01`, `prop_read = 0x02`, `prop_write_no_resp = 0x04`, `prop_write = 0x08`, `prop_notify = 0x10`, `prop_indicate = 0x20`.
- Enums (`.unset` first): `AddressKind`, `PermissionStatus`, `SecurityRequirement`.
- `Uuid` (0-heap 128-bit packed `hi`/`lo` with `parse_uuid`, `uuid_from_u16`, `equal`, `format_hex_into`, `is_valid`).
- `AdField` (`destroy()`), `parse_advertisement_payload(raw []u8, max_len int) ![]AdField`.
- `Peripheral` (`is_address_stable() bool`, `is_fresh(now_mono_ns u64, max_age_ns u64) bool`).
- `Characteristic`, `Service`, `ScanFilter`, `AdapterConfig`, `BleProviderRef` (`BlePermissionFn`, `BleLinkSecurityFn`, `BleDiscoverFn`, `BleReadCharFn`, `BleWriteCharFn`), `Adapter` (`new_adapter`, `discover`, `read_characteristic_into`, `write_characteristic`, `destroy`).

## Invariants & Boundaries

- Every `AdField` returned by `parse_advertisement_payload` sets `trusted = false`.
- Peripherals with `.random_resolvable_private` or `.random_non_resolvable_private` always report `is_address_stable() == false`.
- `Adapter` fails closed whenever `permission != .granted`.
