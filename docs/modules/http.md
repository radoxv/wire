# Module `wire.http`

- **V6 Surface:** `http` (P1)
- **Import:** `import wire.http`
- **Layer:** 1
- **Allowed runtime imports:** `wire`, `base.context`, `base.errors`, `observe`, `security.capabilities`, `sync`, `tasks.resilience`, `time`
- **Error code range:** `130100..130199`

## Responsibility

Explicit-policy HTTP client, middleware pipeline, bounded streaming body reader,
anti-downgrade redirect handling, idempotency-guarded retries, and
concurrency-bounded HTTP server with graceful shutdown. Delegates raw socket
and TLS I/O to `HttpTransportRef` (e.g. `net.http` / `veb` adapters).

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `130101` | `invalid_input` | Invalid `HttpLimits`, `ClientConfig`, `ServerConfig`, or `HttpTransportRef` |
| `err_uninitialized` | `130102` | `invalid_input` | Operation on zero-valued or destroyed `Request`, `Response`, `Client`, or `Server` |
| `err_invalid_header` | `130103` | `invalid_input` | Invalid header token, CR/LF/NUL injection, or smuggling conflict |
| `err_invalid_method` | `130104` | `invalid_input` | `.unset` or unrecognized HTTP method |
| `err_limit_exceeded` | `130105` | `limit_exceeded` | Header count/bytes, body size, URI length, or middleware/route cap exceeded |
| `err_redirect_forbidden` | `130106` | `conflict` | Redirect received under `.forbid`, cross-origin under `.follow_same_origin`, or `https -> http` downgrade |
| `err_too_many_redirects` | `130107` | `limit_exceeded` | Redirect hops exceeded `HttpLimits.max_redirects` |
| `err_non_idempotent_retry` | `130108` | `conflict` | Retry attempted on non-idempotent method under `.idempotent_only` |
| `err_tls_required` | `130109` | `conflict` | Plaintext `http://` rejected when `allow_plaintext_http == false` |
| `err_canceled` | `130110` | `canceled` | `bctx.Context` canceled before request/read |
| `err_deadline_exceeded` | `130111` | `timeout` | `bctx.Context` deadline exceeded |
| `err_server_overloaded` | `130112` | `unavailable` | Server at `max_concurrent_requests` |
| `err_server_shutting_down` | `130113` | `closed` | Server rejecting new requests during/after graceful shutdown |
| `err_route_not_found` | `130114` | `not_found` | No handler registered for `(method, path)` |
| `err_route_conflict` | `130115` | `conflict` | Duplicate `(method, path)` registration |
| `err_buffer_too_small` | `130116` | `invalid_input` | Caller `dst` buffer too small in `read_body_into` |
| `err_out_of_bounds` | `130117` | `invalid_input` | Header index out of range in `header_at` |
| `err_provider_failed` | `130118` | `unavailable` | Underlying `HttpTransportRef` or `BodyReaderRef` failed |
| `err_peer_verification_failed` | `130119` | `conflict` | Adapter rejected the peer certificate or identity |
| `err_trust_store_unavailable` | `130120` | `invalid_input` | Explicitly selected trust store cannot be resolved or loaded |
| `err_tls_requirement_unsupported` | `130121` | `unsupported` | TLS backend cannot enforce a policy requirement |

`Client.send` accepts the terminal error codes from either `wire` or `wire.http`,
returns the corresponding HTTP error, and never retries that hop. See the
[TLS adapter contract](../tls-adapters.md).

## Public Types & Functions

- `pub fn has_builtin_socket_server() bool` (always `false`)
- Enums (`.unset` first): `Method`, `RedirectPolicy`, `PlaintextPolicy`, `RetryMode`.
- `Header` (`validate() !`, `destroy()`), `HttpLimits` (`validate() !`).
- `Request` (`new_request`, `with_header`, `set_body`, `header_value`, `headers_count`, `header_at`, `body_bytes`, `validate`, `destroy`).
- `BodyReadFn`, `BodyReaderRef`, `Response` (`new_response`, `new_streaming_response`, `is_redirect`, `headers_count`, `header_at`, `header_value`, `read_body_into`, `body_bytes_read`, `destroy`).
- `MiddlewareFn`, `RoundTripFn`, `ClientConfig` (`validate() !`), `HttpTransportRef` (`validate() !`), `Client` (`new_client`, `use_middleware`, `send`, `get`, `destroy`).
- `HandlerFn`, `ServerConfig` (`validate() !`), `Server` (`new_server`, `handle`, `dispatch`, `shutdown`, `in_flight`, `is_shutting_down`, `destroy`).

## Invariants & Boundaries

- Header validation rejects CR/LF/NUL/CTL bytes, duplicate `Content-Length`, malformed or overflowing `Content-Length` values, and simultaneous `Content-Length` + `Transfer-Encoding` (RFC 9112 smuggling defense).
- Response admission enforces method/status-aware `Content-Length` agreement on buffered responses (preserving bodyless `HEAD`, `1xx`, `204`, and `304` semantics) and error-atomic `Content-Length` enforcement on streaming `read_body_into` reads.
- Redirect handling unconditionally refuses `https -> http` scheme downgrade, strips `Authorization`/`Cookie`/`Proxy-Authorization`/`Idempotency-Key` headers on cross-origin redirects, and strips body-describing headers (`Content-Length`, `Content-Type`, `Transfer-Encoding`, `Content-Encoding`, `Content-Language`, `Content-Location`, `Trailer`) on `303 See Other` rewrites.
- `Server.shutdown` stops admitting new requests immediately and waits up to context deadline for `in_flight() == 0`.
