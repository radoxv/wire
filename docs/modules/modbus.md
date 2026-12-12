# Module `wire.modbus`

- **V6 Surface:** `net.modbus` (P2)
- **Import:** `import wire.modbus`
- **Layer:** 1
- **Allowed runtime imports:** `wire`, `base.context`, `base.errors`, `codec`, `embedded.hal`, `math`, `observe`, `sync`
- **Error code range:** `131000..131099`

## Responsibility

Industrial Modbus RTU and TCP (MBAP) framing codecs, standard CRC-16/Modbus
(polynomial `0xA001`), overlap-checked versioned `RegisterMap` decoding with
explicit 32-bit word ordering (`.big_word` ABCD vs `.little_word` CDAB), linear
engineering-unit scaling, `embedded.hal.SampleQuality`, and timeout/diagnostic
`Client` over `ModbusProviderRef`. Explicitly discloses that standard Modbus
provides **no protocol-level authentication**.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `131001` | `invalid_input` | Invalid `RegisterSpec`, `ClientConfig`, or `ModbusProviderRef` |
| `err_uninitialized` | `131002` | `invalid_input` | Operation on zero-valued or destroyed `RegisterMap` or `Client` |
| `err_invalid_frame` | `131003` | `corrupt` | Invalid unit ID, PDU length outside `1..253`, non-zero MBAP protocol ID, or length mismatch |
| `err_corrupt_crc` | `131004` | `corrupt` | Modbus RTU CRC-16 mismatch |
| `err_buffer_too_small` | `131005` | `invalid_input` | Caller `dst` buffer too small in `*_into` (left untouched) |
| `err_address_overlap` | `131006` | `conflict` | Overlapping register addresses or duplicate names in `RegisterMap` |
| `err_register_not_found` | `131007` | `not_found` | Named register absent from `RegisterMap` |
| `err_invalid_quantity` | `131008` | `invalid_input` | Register quantity outside Modbus `1..125` or wrong raw register count |
| `err_non_finite` | `131009` | `invalid_input` | `NaN`/`Inf` scale, offset, or decoded `f32` value |
| `err_canceled` | `131010` | `canceled` | `bctx.Context` canceled |
| `err_deadline_exceeded` | `131011` | `timeout` | `bctx.Context` deadline exceeded |
| `err_provider_failed` | `131012` | `unavailable` | Underlying Modbus transport provider failed |

## Public Types & Functions

- `pub const max_pdu_bytes = 253` and `pub const max_read_registers = u16(125)`
- `pub fn has_protocol_authentication() bool` (always `false`)
- Enums (`.unset` first): `FunctionCode`, `RegisterKind`, `WordOrder`, `TransportMode`.
- `crc16_modbus(data []u8) u16`.
- `encode_rtu_frame_into`, `decode_rtu_frame`, `encode_tcp_mbap_into`, `decode_tcp_mbap`, `encode_read_registers_pdu_into`.
- `RegisterSpec`, `RegisterValue`, `RegisterMap` (`new_register_map`, `lookup`, `version`, `len`, `destroy`), `decode_register_value`.
- `ClientConfig`, `ClientDiagnostics`, `ModbusProviderRef` (`ModbusReadRegsFn`), `Client` (`new_client`, `read_register`, `diagnostics`, `has_protocol_authentication`, `destroy`).

## Invariants & Boundaries

- Standard Modbus RTU/TCP carries zero cryptographic authentication or integrity against active attackers; deploy over authenticated network isolation or TLS/VPN.
- `RegisterMap` rejects overlapping 1-register and 2-register ranges and non-finite scale/offset factors at construction time.
