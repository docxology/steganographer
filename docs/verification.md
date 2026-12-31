# Verification — steganographer

These commands run from a clean checkout and prove the repository-standard and
repository-specific surfaces without network access (install the stack
dependencies first as described in the README or `docs/guides/getting-started.md`).

## Commands and what they prove

```bash
cargo test --workspace --locked
python scripts/check_versioning.py --root .
python scripts/render_manuscript.py --root . --validate-only
# API docs are curated in docs/api/index.md
python -m pytest --noconftest tests/test_repository_standard.py -q
```

| Surface | Verified by |
| --- | --- |
| Repository tests | `cargo test --workspace --locked` |
| cargo fmt --all -- --check | Additional repository gate (see `docs/guides/testing.md`) |
| cargo clippy --workspace --all-features --all-targets --locked -- -D warnings | Additional repository gate (see `docs/guides/testing.md`) |
| python -m pytest --noconftest tests/test_repository_standard.py -q | Additional repository gate (see `docs/guides/testing.md`) |
| Versioning | `python scripts/check_versioning.py --root .` — version matches `pyproject.toml`, `CITATION.cff`, `CHANGELOG.md`, manuscript `paper.version`, and package/workspace manifests where present |
| Manuscript sources | `python scripts/render_manuscript.py --root . --validate-only` — listed sections exist, are non-empty, and contain no unresolved `{{token}}`/`<<TOKEN>>` placeholders |
| Rendered manuscript check (optional offline render) | `python scripts/render_manuscript.py --root . --formats md,html` then `python scripts/render_manuscript.py --root . --check` — outputs match `output/manuscript/render_manifest.json` digests |
| API docs | `docs/api/README.md` and `docs/api/index.md` describe the interfaces and link real sources |
| Repository-standard tests | `python -m pytest --noconftest tests/test_repository_standard.py -q` — required files, docs layout, README surfaces, manuscript contract, version alignment, and CI workflow presence |
| External compliance audit | `python scripts/check_compliance.py --root <repo>` from `docxology/template_docxology_public` — all required checks of the docxology public-repository standard |

CI runs `cargo check --workspace --all-features --all-targets --locked`, `cargo build --workspace --locked`, `cargo test --workspace --locked`, optional-feature tests, clippy, rustdoc, and adds the Python compliance job (`tests/test_repository_standard.py`, versioning, manuscript validation).

CI runs the commands above in `.github/workflows/`.

## Expected results

Version 0.9.1 is consistent across the Cargo workspace (`Cargo.toml` `[workspace.package].version`), `pyproject.toml` (standard manifest mapping), `CITATION.cff`, `docs/manuscript/config.yaml`, and `CHANGELOG.md`. The manuscript validator reports all checks passing;
the repository-standard tests pass; the repository's own test suite passes as
recorded in its CI or local run. The repository-standard tests compare the
curated [API index](api/index.md) with the core module declarations and
Cargo feature table. Do not hand-edit generated artifacts such as
`output/manuscript/render_manifest.json`.
