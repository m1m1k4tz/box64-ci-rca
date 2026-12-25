# box64-ci-rca

Noise-stripping, signal-only CI Root-Cause Analysis (RCA) extractor, composite GitHub Action, and reusable workflows for [Box64](https://github.com/ptitSeb/box64) and its companion suite ([box64-triage](https://github.com/m1m1k4tz/box64-triage), [box64-wrapper-diff](https://github.com/m1m1k4tz/box64-wrapper-diff), [box64-opcode-matrix](https://github.com/m1m1k4tz/box64-opcode-matrix), [box64-dynarec-oracle](https://github.com/m1m1k4tz/box64-dynarec-oracle)).

Zero third-party Python dependencies (Python 3.10+ stdlib only).

## Why Signal-Only CI RCA?

Raw Box64 CI logs (`BOX64_LOG=1`, `BOX64_SHOWSEGV=1`, `ctest`, `ninja`, QEMU stderr) are 90%+ noise: startup banners, `Using native(wrapped)` lists, passing tests, build progress lines, and repeated identical `PltResolver` / `Dynarec` cascades.

`box64-ci-rca` automatically turns raw logs and companion JSON outputs into strictly maintainer-actionable CI signal:

1. **Drops benign noise**: strips ANSI escapes, GitHub Actions timestamps, Box64 banners/library-load chatter, passing CTest rows, `Emitting ... bytes` lines, and build progress.
2. **Deduplicates by ASLR-invariant root-cause fingerprint**: collapses cascading duplicates (e.g., 50 `PltResolver` misses for one symbol or repeated crashes at different ASLR addresses) into 1 counted row.
3. **Filters pre-existing baseline failures**: when ingesting `box64-triage pr-test` or `box64-triage box32-test` A/B JSON, surfaces only newly regressed tests/probes vs. the exact PR base (stripping `both_fail` noise).
4. **Publishes native GitHub UI signal**: writes a compact Markdown table to `$GITHUB_STEP_SUMMARY`, emits inline `::error` / `::warning` annotations (with exact `file:line` for wrapper `lint` and `check-arity` C-signature mismatches), and optionally maintains a single sticky PR comment (`<!-- box64-ci-rca -->`) that edits in place instead of spamming threads—and posts nothing on clean runs.

## Drop-In Composite Action (`uses: m1m1k4tz/box64-ci-rca@main`)

Add as an `if: always()` (or `if: failure()`) step in any Box64 CI job:

```yaml
- name: Distill Box64 CI failure into signal-only RCA
  id: rca
  if: always()
  uses: m1m1k4tz/box64-ci-rca@main
  with:
    inputs: |
      ci-logs/ctest.log
      triage-out/rca_report.json
      lint/wrappedlibc_lint.json
    title: "Box64 RV64 CI RCA"
    write-step-summary: "true"
    emit-annotations: "true"
    post-pr-comment: "false" # set "true" on PRs with issues:write for sticky comments
    fail-on-error: "true"
```

### Action Outputs

| Output | Description |
| :--- | :--- |
| `status` | `pass` (0 error findings) or `fail` |
| `primary-route` | `clean`, `route_a_wrapper_gap`, `route_b_dynarec_bug`, or `route_c_test_or_crash` |
| `finding-count` | Count of unique deduplicated findings |
| `error-count` | Count of `severity=error` findings |
| `has-findings` | `true` or `false` |
| `top-fingerprint` | Stable 12-char SHA-1 fingerprint of the top finding |
| `noise-reduction-pct` | Percentage of raw input lines stripped as noise |
| `json-path` / `markdown-path` | Paths to generated `signal_rca.json` / `signal_rca.md` |

## Reusable Workflows (`.github/workflows/`)

Call directly from a Box64 fork or downstream testing repo via `workflow_call` (or run manually via `workflow_dispatch`):

1. **[`box64-pr-rca.yml`](.github/workflows/box64-pr-rca.yml)**: Out-of-tree exact-base vs. PR-head `box64-triage pr-test` (`x86_64`, `arm64`, or `rv64` with automatic cross-toolchain + QEMU install, `Ninja`+`ccache`, `ctest` / optional `bench-kernels`), `box64-wrapper-diff lint` + `check-arity --critical-only` on changed `src/wrapped*` files, and `box64-triage box32-test` A/B probes when `box32: true` on `x86_64`—distilled into signal-only summary + inline annotations.
2. **[`box64-rv64-smoke-rca.yml`](.github/workflows/box64-rv64-smoke-rca.yml)**: Cross-compiles Box64 for RV64 (`riscv64-linux-gnu-gcc`), runs curated `box64-triage bench` micro-kernels under `qemu-riscv64` (`vlen256_zfa`), and emits signal-only RCA on any regression.
3. **[`box64-wrapper-audit-rca.yml`](.github/workflows/box64-wrapper-audit-rca.yml)**: Runs full 32-bit and 64-bit `box64-wrapper-diff check-arity --critical-only` plus optional `box64-triage box32-test` probes against a Box64 branch/ref to track open wrapper mismatches (`#4960`, `#4973`, etc.) in a single GitHub Step Summary.
4. **[`ci.yml`](.github/workflows/ci.yml)**: Self-test CI running the unit suite and dogfooding `./` on `tests/fixtures/noisy_ci_failure.log`.

Example caller in a fork:

```yaml
jobs:
  pr-rca:
    uses: m1m1k4tz/box64-ci-rca/.github/workflows/box64-pr-rca.yml@main
    with:
      box64-repository: ptitSeb/box64
      pr-number: 4962
      box32: true
      ctest-regex: "test0[1-9]"
```

## Standalone CLI Usage

```bash
# Strip noise from raw Box64/CTest logs and companion JSON reports
./scripts/box64_ci_rca.py extract \
  tests/fixtures/noisy_ci_failure.log \
  --json-out /tmp/signal_rca.json \
  --annotations

# Pipe directly from a Box64 run
BOX64_LOG=1 box64 ./app 2>&1 | ./scripts/box64_ci_rca.py extract -
```

## Running Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
