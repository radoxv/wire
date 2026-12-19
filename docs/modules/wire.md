# Module `wire` (Root)

- **V6 Surface:** `net.protocols` (P1)
- **Import:** `import wire`
- **Layer:** 0
- **Allowed runtime imports:** `base.clock`, `base.context`, `base.errors`, `codec`, `observe`, `security.capabilities`, `sync`, `tasks.resilience`
- **Error code range:** `130000..130099`

## Responsibility

Provides the uniform protocol adapter vocabulary separating transport
(`TransportProviderRef`), framing (`Frame`, `FrameLimits`, CRC32C via `codec`),
endpoint parsing (`Endpoint`, `parse_endpoint`), session lifecycle
(`Connection`, `SessionState`), reconnect backoff (`ReconnectPolicy` via
`tasks.resilience`), and strict TLS verification policy (`TlsPolicy`). Never
builds a monolithic networking framework or reimplements TLS.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `130001` | `invalid_input` | Invalid `TlsPolicy`, `FrameLimits`, `ReconnectPolicy`, `SessionConfig`, or provider |
| `err_uninitialized` | `130002` | `invalid_input` | Operation on zero-valued or destroyed `Connection` / `Endpoint` |
| `err_invalid_uri` | `130003` | `invalid_input` | Malformed URI, embedded userinfo, control bytes, or port out of range |
| `err_unsupported_scheme` | `130004` | `unsupported` | URI scheme absent from explicit `allowed_schemes` |
| `err_tls_required` | `130005` | `conflict` | Secure scheme paired with disabled TLS policy or non-TLS provider |
| `err_limit_exceeded` | `130006` | `limit_exceeded` | URI, frame header, or frame payload exceeds configured bounds |
| `err_buffer_too_small` | `130007` | `invalid_input` | Caller `dst` buffer too small in `*_into` (left untouched) |
| `err_corrupt_frame` | `130008` | `corrupt` | Truncated header, invalid magic, or CRC32C checksum mismatch |
| `err_closed` | `130009` | `closed` | Operation on closed `Connection` |
| `err_canceled` | `130010` | `canceled` | `bctx.Context` canceled before transport call |
| `err_deadline_exceeded` | `130011` | `timeout` | `bctx.Context` deadline exceeded before transport call |
| `err_provider_failed` | `130012` | `unavailable` | Underlying `TransportProviderRef` reported failure |
| `err_reconnect_forbidden` | `130013` | `conflict` | Reconnect delay requested under `ReconnectMode.never` |
| `err_egress_denied` | `130014` | `conflict` | `security.capabilities.NetworkEgressCapability` denied destination |
| `err_peer_verification_failed` | `130015` | `conflict` | Adapter rejected the peer certificate or identity |
| `err_trust_store_unavailable` | `130016` | `invalid_input` | Explicitly selected trust store cannot be resolved or loaded |
| `err_tls_requirement_unsupported` | `130017` | `unsupported` | TLS backend cannot enforce a policy requirement |

## Public Types & Functions

- `pub const version = '0.3.1'`
- `pub fn has_builtin_tls_stack() bool` (always `false`)
- Enums (`.unset` first): `TransportKind`, `TlsVerifyMode`, `TlsVersion`, `SessionState`, `ReconnectMode`.
- `TlsPolicy` (`validate() !`), `FrameLimits` (`validate() !`), `ReconnectPolicy` (`validate() !`), `SessionConfig` (`validate() !`), `TransportProviderRef` (`validate() !`).
- `Endpoint`: `parse_endpoint`, `clone_owned`, `validate() !`, `is_secure_scheme() bool`, `is_secure_scheme_name`, `format_into`, `authorize_egress`, `destroy()`.
- `Frame`: `new_frame`, `encode_wire_frame_into`, `decode_wire_frame`, `destroy()`.
- `Connection`: `connect`, `send`, `receive`, `reconnect`, `next_reconnect_delay_ns`, `state`, `frames_sent`, `frames_received`, `close`, `destroy()`. Provider callbacks: `ConnectFn`, `SendFrameFn`, `RecvFrameFn`, `CloseConnFn`.

## Invariants & Boundaries

- `parse_endpoint` rejects embedded `user:pass@` credentials, CR/LF/NUL/whitespace, and port `0`.
- `encode_wire_frame_into` and `decode_wire_frame` enforce `FrameLimits` before allocating and delegate framing integrity to `codec`.
- `has_builtin_tls_stack() == false`: TLS handshakes and certificate validation must be provided by an audited `TransportProviderRef`.
- See the [TLS adapter contract](../tls-adapters.md) for trust-store resolution,
  rotation, and terminal errors. `is_terminal_tls_error(code)` identifies
  the provider codes that caller-managed reconnect loops must not retry.
