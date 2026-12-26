# API reference — steganographer

Steganographer is a Rust workspace with five crates. Public Rust APIs are
documented by rustdoc (`cargo doc --workspace --all-features --no-deps --locked`,
built with warnings denied in CI) and by the repository guides under `docs/`.

- [index.md](index.md) — workspace crate and module index
- [../cli-reference.md](../cli-reference.md) — CLI subcommands and flags
- [../getting-started.md](../getting-started.md), [../cryptography.md](../cryptography.md),
  [../algorithms.md](../algorithms.md), [../threat-model.md](../threat-model.md),
  [../gstreamer.md](../gstreamer.md) — architecture, algorithms, and platform notes
- `steganographer-wasm` exposes browser bindings; `steganographer-dashboard`
  serves the live verification UI.
