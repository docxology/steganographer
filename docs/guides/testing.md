# Testing — steganographer

## Main test command

```bash
cargo test --workspace --locked
```

CI runs `cargo check --workspace --all-features --all-targets --locked`, `cargo build --workspace --locked`, `cargo test --workspace --locked`, optional-feature tests, clippy, rustdoc, and adds the Python compliance job (`tests/test_repository_standard.py`, versioning, manuscript validation).

## Additional repository gates

```bash
cargo fmt --all -- --check
```

```bash
cargo clippy --workspace --all-features --all-targets --locked -- -D warnings
```

```bash
python -m pytest --noconftest tests/test_repository_standard.py -q
```


## Repository-standard test

`tests/test_repository_standard.py` reads real tracked files and verifies the
required standard surfaces, manuscript section contract (no unresolved
placeholders), version consistency across manifests/citation/changelog, and
README/CI/docs presence. Run it with:

```bash
python -m pytest --noconftest tests/test_repository_standard.py -q
```

CI in `.github/workflows/` invokes this test in a `compliance` job alongside
version, manuscript, and API-doc checks.
