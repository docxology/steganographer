# Getting started — steganographer

Rust toolchain (workspace MSRV 1.91) and GStreamer development libraries for the gst/cli features (`brew install gstreamer` on macOS or `libgstreamer1.0-dev libgstreamer-plugins-base1.0-dev` on Linux). Python 3 with pytest/pyyaml for the standard script and test.

## Repository layout

- `docs/` — documentation, guides, manuscript, API notes, release notes
- `tests/` — test suite
- `.github/workflows/` — continuous integration
- stack manifest: `pyproject.toml`, `Cargo.toml`

## First checks

```bash
cargo test --workspace --locked
python scripts/check_versioning.py --root .
python scripts/render_manuscript.py --root . --validate-only
```

See [../verification.md](../verification.md) for what each command proves and
[../repository-standard.md](../repository-standard.md) for the standard.
