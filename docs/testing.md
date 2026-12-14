# Testing & Verification Strategy — `radoxv/wire`

Every module carries three complementary verification layers:

1. **Native unit, negative, boundary, and error-atomicity suites (`*_test.v`):**
   exercise all public functions, `.unset`/zero-value rejection, exact boundary
   ceilings, malformed packet/header rejection, replay/downgrade rejection, and
   unchanged-state invariants on error.
2. **Mathematical law and model-based suites (`*_laws_test.v`):**
   verify round-trip, algebraic, conservation, partial-order, and differential
   invariants against independent reference oracles with pinned deterministic
   seeds (see [`docs/laws.md`](laws.md)).
3. **DRIFT behavioural contract & mutant suites (`tools/drift/tests/*_drift_test.v`):**
   execute every case in `.drift/contracts/wire-*.toml` under `-W -gc none`
   using the vendored `drift_v` bridge (`tools/drift/bridges/drift_v`),
   verifying both `verified` observations and `0 survived` contract mutants.

## Local & CI Verification Gates

| Target | Checks |
| --- | --- |
| `make check-imports` | Strict Phase-05 DAG allow-list, acyclicity, zero `drift_v`/`vlib/log` imports |
| `make check-docs` | Version parity, module doc links, internal Markdown links, Quick Start `-W -gc none -check` |
| `make ext-probe` | External `VMODULES` consumer importing `wire` + submodules alongside `vlib/net` & `vlib/net.http` (0 shadowing) under GC and `-gc none` ASan/LSan/UBSan |
| `make fmt` | `v fmt -verify` across root, all 15 submodules, and `examples/` |
| `make vet` | `v vet` across every `.v` file including `*_test.v` (nonzero on any output) |
| `make test` | Native unit + law suites + runnable examples via `tools/test.py` |
| `make lsan` | Every `*_test.v` and `examples/*/main.v` compiled and executed under `-gc none` GCC ASan/LSan/UBSan (0 leaks) |
| `make tsan` | Concurrent `*_test.v` binaries (7 suites) compiled and executed under `-gc none` Linux GCC TSan (`setarch -R`, 0 races; enabled in CI via `run_tsan: true`) |
| `make lint` | `vlint` schema v2 config check + full-tree zero-diagnostic scan (`--check-suppressions`) |
| `make bridge-provenance` | SHA-256 verification of vendored `drift_v` bridge |
| `make drift-check` / `make drift-gate` | DRIFT config/contract integrity and full contract + mutant gate |
| `make check-ci` | Full Linux CI parity: `make check && make tsan` (`make check` keeps `tsan` separate so environments without Linux GCC TSan see zero drift) |
| `v -os windows -check` | Cross-OS Windows check (plus native Windows CI runner) |

For full Linux CI parity locally, run:

```sh
V_C_ERROR_BUG_REPORT_DISABLED=1 make check-ci
```

Before merging green code PRs, run a [Countergreen](https://github.com/rad-ox/countergreen)
test-adequacy pass against the pre-implementation commit SHA to catch weak
assertions and missing negative cases.
