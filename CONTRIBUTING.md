# Contributing to steganographer

1. Read [AGENTS.md](AGENTS.md) and [docs/repository-standard.md](docs/repository-standard.md).
2. Create a focused branch from `main`.
3. Keep code, docs, manuscript, tests, and `CHANGELOG.md` in sync.
4. Run the local checks in [docs/verification.md](docs/verification.md).
5. Open a pull request with problem, change, and validation evidence. Required
   CI checks must pass; do not bypass gates.

## Coverage gate

Run the Rust workspace coverage gate locally with:

```bash
cargo llvm-cov --workspace --all-features --locked --lcov --output-path coverage/lcov.info --fail-under-lines 70
```

CI installs `llvm-tools-preview` and `cargo-llvm-cov`, enforces the 70% line floor, and uploads `coverage/lcov.info` as the `rust-coverage-lcov` artifact. The core-library reference run measured 87.15% line coverage.
