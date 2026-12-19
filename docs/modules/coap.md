# Module `wire.coap`

- **V6 Surface:** `net.coap` (P2)
- **Import:** `import wire.coap`
- **Layer:** 1
- **Allowed runtime imports:** `wire`, `base.context`, `base.errors`, `observe`, `security.identity`, `sync`
- **Error code range:** `130500..130599`

## Responsibility

RFC 7252 Constrained Application Protocol binary codec and RFC 7641 Observe
freshness client adapter. Encodes/decodes headers, 0..8 byte tokens, delta-coded
options (including 13/14 extended deltas and lengths), and `0xFF` payload
markers with fail-closed bounds before allocation. Delegates UDP/DTLS/OSCORE
transport to `CoapTransportRef`.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `130501` | `invalid_input` | Invalid `CoapLimits`, `ClientConfig`, or `CoapTransportRef` |
| `err_uninitialized` | `130502` | `invalid_input` | Operation on zero-valued or destroyed `Client` or `ObserveHandle` |
| `err_malformed_packet` | `130503` | `corrupt` | Truncated packet, version != 1, TKL > 8, reserved nibble 15, or bare `0xFF` |
| `err_invalid_token` | `130504` | `invalid_input` | Token length > `max_token_bytes` or response token mismatch |
| `err_limit_exceeded` | `130505` | `limit_exceeded` | Payload, option count, or option byte length exceeded |
| `err_buffer_too_small` | `130506` | `invalid_input` | Caller `dst` buffer too small in `encode_packet_into` (left untouched) |
| `err_security_required` | `130507` | `conflict` | Plaintext `coap://` rejected unless `allow_insecure_coap == true` |
| `err_stale_observe` | `130508` | `conflict` | Observe notification sequence older than last accepted observation |
| `err_canceled` | `130509` | `canceled` | `bctx.Context` canceled |
| `err_deadline_exceeded` | `130510` | `timeout` | `bctx.Context` deadline exceeded |
| `err_provider_failed` | `130511` | `unavailable` | Underlying `CoapTransportRef` failed |

## Public Types & Functions

- `pub const coap_version = u8(1)`, `pub const max_rfc_token_bytes = 8`, `pub const observe_reorder_window_ns = u64(128_000_000_000)`
- Enums (`.unset` first): `MessageType`, `MethodCode`, `ObserveAction`, `SecurityTransportPolicy`.
- Standard CoAP response code constants (`code_created` .. `code_service_unavailable`).
- `CoapLimits` (`validate() !`), `CoapOption` (`destroy()`), `Packet` (`destroy()`).
- `encode_packet_into(pkt &Packet, mut dst []u8, limits CoapLimits) !int`, `decode_packet(src []u8, limits CoapLimits) !Packet`.
- `ObserveState`, `is_newer_observe_seq(prev_seq u32, prev_mono_ns u64, next_seq u32, next_mono_ns u64) bool`, `is_representation_fresh(observed_mono_ns u64, now_mono_ns u64, max_age_ns u64) bool`.
- `Request`, `Response` (`new_response`), `ObserveHandle` (`accept_notification`, `is_fresh`, `destroy`), `ClientConfig`, `CoapExchangeFn`, `CoapTransportRef`, `Client` (`new_client`, `send`, `get`, `observe`, `cancel_observe`, `destroy`).

## Invariants & Boundaries

- Exchange errors in the terminal TLS range of `wire` are preserved for DTLS.
  See the [TLS adapter contract](../tls-adapters.md).

- `decode_packet` validates TKL `<= 8`, option deltas/lengths, and `limits` prior to allocating payload or option arrays.
- `is_newer_observe_seq` implements the exact RFC 7641 §3.4 24-bit modular comparison with monotonic `max_age_ns` freshness override.
- Response token bytes must match the request token byte-for-byte.
