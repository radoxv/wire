# TLS adapter contract

`wire` validates the shape of `TlsPolicy`; it does not open trust stores,
perform handshakes, or verify certificates. An adapter advertising TLS or DTLS
support must enforce the full policy before reporting success or sending
application data. The adapter owns trust resolution and backend configuration.
`.unset` is invalid; plaintext is allowed only by the caller's explicit
plaintext policy, never as a fallback from a failed TLS attempt.

## Trust store resolution and rotation

- Resolve `trust_store_id` as an opaque identifier against explicit configuration
  scoped to the adapter instance. An unknown ID, or a selected store that is
  absent, empty, unreadable, or corrupt, must fail with
  `wire.err_trust_store_unavailable`. An ID does not imply a filesystem path,
  the system store, or a bundled root set. The system store is usable only when
  the requested ID explicitly selects it and the backend can honor that selection.
- Never silently consult default roots, a bundled CA set, or ambient environment
  overrides in place of the selected store. Do not invoke process-wide
  CA or fallback installers or mutate global TLS configuration to satisfy a
  per-instance policy.
- If a store is file-backed, read and validate a bounded snapshot and configure
  the backend from that snapshot, not by reopening the path after validation.
  On rotation, publish a new immutable generation. Once it is active, do not
  reuse pooled connections or resumable sessions verified under an older
  generation for new work. Isolate reuse by peer authority and verification
  name (including SNI when applicable), backend, TLS policy, client identity,
  store ID, and generation. Drain or retire superseded resources.
- Enforce `min_version`, hostname verification, and `require_client_cert`
  when set. If a backend or platform cannot enforce a requirement or isolate the
  requested store semantics, reject it rather than weakening policy.

## Terminal errors

| Provider-side `wire` code | `wire.http` result | Category | Condition |
| --- | --- | --- | --- |
| `err_peer_verification_failed` (`130015`) | `130119` | `conflict` | Peer chain, hostname/SAN, validity period, EKU, or configured pin rejected |
| `err_trust_store_unavailable` (`130016`) | `130120` | `invalid_input` | Selected trust store cannot be resolved or loaded |
| `err_tls_requirement_unsupported` (`130017`) | `130121` | `unsupported` | Backend cannot enforce the minimum version, mTLS, or requested store semantics |

Adapters must return an owned error with the listed category and a sanitized
diagnostic. `wire.connect`, `Connection.reconnect`, `wire.rpc`, `wire.mqtt`, and
`wire.coap` preserve these provider errors as returned. Stop caller-managed
reconnect or retry on these codes; only a change to the offending policy, peer,
trust, or backend justifies another attempt.

`wire.http.Client.send` accepts either code range and normalizes to the HTTP
code and category above without retrying the failed hop, even with an
idempotency key or after a redirect. RPC adapters layered on `wire.http` must
translate that HTTP result back to the corresponding `wire` code before
returning from `RpcCallFn`. Legacy `err_provider_failed` retains its existing
retry behavior and must not be used for known terminal TLS failures.

`TlsPolicy` passed to a callback is borrowed for that call. If an adapter
needs it afterward, use `clone_owned()` and release that copy with `destroy()`.
