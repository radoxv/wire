# Release Checklist — `radoxv/wire`

1. Verify `v.mod` version matches `wire.v` (`pub const version`), clean
   `CHANGELOG.md` heading `## X.Y.Z` (without date), and pinned `v_deps` tags
   in `.github/workflows/ci.yml`.
2. Obtain explicit owner approval on `.drift/config.toml` and all 16
   `.drift/contracts/wire-*.toml` files (`drift check .drift` and
   `drift sweep .drift/contracts --root . --json` clean).
3. Run full local pre-flight: `V_C_ERROR_BUG_REPORT_DISABLED=1 make check`
   (`check-imports`, `check-docs`, `ext-probe`, `fmt`, `vet`, `test`, `lsan`
   0 leaks, `lint` 0 diagnostics, `bridge-provenance`, `drift-check`,
   `drift-gate` 0 survived mutants) plus `v -os windows -check`.
4. Complete [Countergreen](https://github.com/rad-ox/countergreen) test-adequacy
   review on the implementation diff.
5. Push to `main` and verify green GitHub Actions CI on both Linux and Windows
   (`ci / ci-gate`).
6. Harden the GitHub repository via
   `tools/harden-github-repo.sh --repo radoxv/wire --ci-check "ci / ci-gate" --topics "vlang,library,gc-none,wire,http,rpc,mqtt,protocols,networking" --discussions`.
7. Build and verify reproducible source archive and inner/outer `SHA256SUMS`
   with `make package`.
8. Run an [Assertide](https://github.com/rad-ox/assertide) evidence-bound check
   over HEAD commit, CI, DRIFT, and Countergreen receipts.
9. Push annotated tag `vX.Y.Z` and confirm `.github/workflows/release.yml`
   publishes the GitHub Release, verified assets, and SLSA provenance
   attestation.
