# Module `wire.rpc`

- **V6 Surface:** `rpc` (P2)
- **Import:** `import wire.rpc`
- **Layer:** 2
- **Allowed runtime imports:** `wire`, `wire.http`, `base.context`, `base.errors`, `codec.json`, `codec.schema`, `flow`, `observe`, `security.identity`, `sync`
- **Error code range:** `130200..130299`

## Responsibility

Typed, schema-first RPC client, server, method registry, and backpressure-bounded
stream adapter targeting standard wire bindings (`grpc_http2`, `connect_http`,
`json_rpc_2`). Enforces `codec.schema` versioning/compatibility, deadline
propagation via `bctx.Context`, auth subject checks, idempotency keys, and
`flow.Channel`-backed streaming flow control.

## Stable Error Codes

| Constant | Code | Category | Meaning |
| --- | --- | --- | --- |
| `err_invalid_config` | `130201` | `invalid_input` | Invalid `ClientConfig`, `ServerConfig`, `StreamConfig`, or `RpcTransportRef` |
| `err_uninitialized` | `130202` | `invalid_input` | Operation on zero-valued or destroyed `Client`, `Server`, or `Stream` |
| `err_invalid_method` | `130203` | `invalid_input` | Empty/malformed service/method name, invalid `SchemaVersion`, or zero limits |
| `err_schema_incompatible` | `130204` | `conflict` | Request schema version or `codec.schema` compatibility check failed |
| `err_unauthenticated` | `130205` | `conflict` | Missing `auth_subject` on method with `require_auth == true` |
| `err_deadline_required` | `130206` | `invalid_input` | Missing context deadline when `require_deadline == true` |
| `err_canceled` | `130207` | `canceled` | `bctx.Context` canceled |
| `err_deadline_exceeded` | `130208` | `timeout` | `bctx.Context` deadline exceeded |
| `err_limit_exceeded` | `130209` | `limit_exceeded` | Request/response payload or registered method cap exceeded |
| `err_method_not_found` | `130210` | `not_found` | Unregistered `(service, method)` |
| `err_method_conflict` | `130211` | `conflict` | Duplicate `(service, method)` registration |
| `err_stream_closed` | `130212` | `closed` | Operation on closed `Stream` |
| `err_stream_full` | `130213` | `unavailable` | Non-blocking send rejected by full `Stream` |
| `err_provider_failed` | `130214` | `unavailable` | Transport or handler failed |

## Public Types & Functions

- Enums (`.unset` first): `WireBinding`, `DeadlinePolicy`, `StatusCode`.
- `MethodSpec` (`new_method_spec`, `validate() !`, `full_name() !string`, `destroy()`), `CallRequest` (`new_call_request`, `validate(spec) !`, `destroy()`), `CallReply` (`new_call_reply`, `is_ok() bool`, `destroy()`).
- `RpcCallFn`, `ClientConfig`, `RpcTransportRef`, `Client` (`new_client`, `call`, `destroy`).
- `ServerConfig`, `RpcHandlerFn` (receives verified `&identity.Identity`), `Server` (`new_server`, `register`, `check_schema_evolution`, `dispatch`, `method_count`, `destroy`).
- `StreamConfig`, `StreamMessage`, `Stream` (`new_stream`, `send`, `try_send`, `receive`, `close`, `len`, `cap`, `destroy`).

## Invariants & Boundaries

- `Client.call` preserves terminal provider TLS errors in the `wire` range.
  `RpcCallFn` adapters layered on HTTP must translate HTTP terminal codes back
  to the corresponding `wire` codes. See the [TLS adapter contract](../tls-adapters.md).

- No proprietary RPC framing: `WireBinding` restricts bindings to gRPC/HTTP2, Connect/HTTP, or JSON-RPC 2.0 via `RpcTransportRef`.
- `Stream` delegates bounded backpressure and cancellation directly to `flow.Channel`.
