# Module `wire.can`

- **V6 Surface:** `net.can` (P2)
- **Import:** `import wire.can`
- **Layer:** 1
- **Allowed runtime imports:** `wire`, `base.context`, `base.errors`, `embedded.hal`, `observe`, `sync`
- **Error code range:** `131200..131299`

## Responsibility

CAN 2.0A/B, CAN FD, and CANopen adapter enforcing exact ISO 11898-1 frame ID
widths (11-bit standard `0..0x7FF`, 29-bit extended `0..0x1FFFFFFF`), exact
CAN/CAN FD DLC-to-length bijection (`0..8` classic; `0..8, 12, 16, 20, 24, 32,
48, 64` FD), ISO 11898-1 bus error state classification, and CANopen `NodeRef`
COB-ID derivation over `CanProviderRef`. Explicitly disclaims functional-safety
certification (`is_safety_certified() == false`).

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `131201` | `invalid_input` | Invalid `BusConfig` or `CanProviderRef` |
| `err_uninitialized` | `131202` | `invalid_input` | Operation on zero-valued or destroyed `Bus` or `Frame` |
| `err_invalid_id` | `131203` | `invalid_input` | Arbitration ID out of 11-bit or 29-bit range |
| `err_invalid_dlc` | `131204` | `invalid_input` | Payload length or DLC not valid under ISO 11898-1 for format |
| `err_invalid_flags` | `131205` | `invalid_input` | `rtr` set on CAN FD frame, or `brs`/`esi` set on classic CAN frame |
| `err_invalid_node` | `131206` | `invalid_input` | CANopen `node_id` outside `1..127` or zero `profile_number` |
| `err_bus_off` | `131207` | `unavailable` | Bus is in `.bus_off` state |
| `err_fd_unsupported` | `131208` | `unsupported` | CAN FD frame sent on a classic-only `Bus` / provider |
| `err_canceled` | `131209` | `canceled` | `bctx.Context` canceled |
| `err_deadline_exceeded` | `131210` | `timeout` | `bctx.Context` deadline exceeded |
| `err_provider_failed` | `131211` | `unavailable` | Underlying CAN controller/SocketCAN provider failed |

## Public Types & Functions

- `pub const max_std_id = u32(0x7FF)` and `pub const max_ext_id = u32(0x1FFFFFFF)`
- `pub fn is_safety_certified() bool` (always `false`)
- Enums (`.unset` first): `FrameFormat`, `BusErrorState`, `CanopenService` (split `.sync` and `.emcy`).
- `dlc_from_len(byte_len int, is_fd bool) !u8`, `data_len_from_dlc(dlc u8, is_fd bool) !int`.
- `classify_bus_error_state(tx_err u16, rx_err u16) BusErrorState`.
- `Frame` (`new_frame`, `new_rtr_frame`, `validate`, `dlc_code`, `is_fd`, `destroy`).
- `BusStatus` (`is_healthy() bool`), `NodeRef` (`validate() !`, `cob_id(service CanopenService) !u32`).
- `BusConfig`, `CanProviderRef` (`CanSendFn`, `CanRecvFn`, `CanStatusFn`), `Bus` (`new_bus`, `send`, `receive`, `status`, `is_safety_certified`, `destroy`).

## Invariants & Boundaries

- `wire.can` enforces framing and bus diagnostic invariants only; it carries **no** ISO 26262 / IEC 61508 functional-safety certification (`is_safety_certified() == false`).
