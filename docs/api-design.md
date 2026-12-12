# API Design Standard — `radoxv/wire`

`radoxv/wire` adheres strictly to **V6 Design Standard 0.2**:

## 1. Core Conventions

- **Native first & dogfooding:** uses V `[]T`, `string`, `?T`, `!T`, `IError`,
  and lower-layer V6 types (`base.errors`, `base.clock`,
  `base.context as bctx`, `memory`, `codec`, `codec.json`, `codec.schema`,
  `tasks.byteio`, `tasks.resilience`, `embedded.hal`, `flow`, `inspect`,
  `observe`, `security`, `security.capabilities`, `security.identity`) without
  inventing a monolithic networking framework.
- **No `vlib/net` shadowing:** the repository is named `wire` (not `net`), and
  none of its 15 top-level submodule directories (`http`, `rpc`, `messaging`,
  `mqtt`, `coap`, `ble`, `threadmesh`, `matter`, `lorawan`, `modbus`, `opcua`,
  `can`, `dds`, `discovery`, `timesync`) collide with `vlib` top-level modules
  or V built-in type keywords (`thread`).
- **Canonical naming:** English `snake_case` functions/fields, `PascalCase`
  types, `new_<type>` / `open_<kind>` / `connect` constructors, `destroy()` for
  idempotent `-gc none` teardown, `validate() !` on every `*Config`, `*Limits`,
  `*Policy`, `*Spec`, and `*Options` struct, `is_valid() bool` for
  diagnostic-free validity predicates.
- **No `pub: valid` / `pub: initialized` input fields:** validity is always
  verified through `validate() !` or `is_valid() bool`, never trusted from a
  caller-set boolean field.
- **Fail-closed enums:** every policy, mode, kind, state, QoS, security mode,
  and status enum places `.unset` first (`0`) so zero-initialized structs fail
  closed. Explicit bitmasks (`ble.prop_*`) reject `0`.
- **`*_into` convention:** caller-supplied output buffers use canonical
  parameter name `mut dst []u8` in `(inputs..., mut dst, policy/limits...)`
  order. Pure codecs and pre-I/O validation/bounds rejections check `dst.len`
  before writing a single byte (error atomicity); I/O-backed reads stage bounded
  chunks before copying into `dst` so limit overflows never corrupt `dst`, while
  partial external provider I/O errors are explicitly classified separately from
  local validation failures.
- **Context alias:** `import base.context as bctx`; blocking or cancellable
  adapter calls take `mut ctx bctx.Context` as the first parameter after the
  receiver. Pure codecs, parsers, and math functions do not take a context.
- **Callback vtables (`*Ref`):** provider vtables place `self voidptr` first;
  user-supplied callbacks (such as HTTP middleware/handlers and RPC handlers)
  place `user_data voidptr` last.
- **Disjoint error code block (`130000..134999`):** every module owns an
  exclusive 100-code sub-block (`130000..131599` allocated for `0.1.0`),
  constructed via `base.errors.new_literal(code, category, '...')`. Control flow
  inspects numeric codes or `base.errors.category_of(err)`, never message text.

## 2. Public API Review Checklist

- [ ] Every `pub struct`, `pub enum`, `pub type`, and `pub fn` has a concise docstring.
- [ ] Every `*Config`, `*Limits`, `*Policy`, and `*Spec` exposes `validate() !` and rejects zero values / `.unset`.
- [ ] No input struct exposes `pub: valid` or `pub: initialized` bool fields.
- [ ] All `*_into` APIs use `mut dst []u8` and preserve `dst` untouched on error.
- [ ] Ownership, borrowing, invalidation, buffer caps, and concurrency are documented.
- [ ] No top-level submodule shadows `vlib` (`net`, `io`, `log`, `crypto`, etc.).
- [ ] Transport, codec, session, and security/retry policies remain cleanly separated behind explicit `*ProviderRef` / `*TransportRef` vtables.
- [ ] Non-universal guarantees expose honest epistemic predicates (e.g. `has_builtin_tls_stack() == false`, `has_protocol_authentication() == false`, `authenticates_identity() == false`, `is_safety_certified() == false`, `qos_2_guarantees_exactly_once_effects() == false`).
- [ ] Behavioural changes are captured in `.drift/contracts/wire-*.toml` and approved by the owner.
