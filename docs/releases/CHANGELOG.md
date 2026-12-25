# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Dashboard bearer-token sources `--auth-token-file` and `--auth-token-stdin`,
  plus the explicit `--allow-unauthenticated-network` opt-in. Non-loopback
  dashboard binds are refused unless a token is configured or the opt-in is
  passed (#17).

### Changed

- Dashboard authentication, origin and bind-policy hardening now applies at
  startup and on WebSocket/mutating routes, and offline image/WAV/raw media
  decoding enforces explicit size and dimension limits (#13–#17).
- `analyze` reads at most `--max-bytes` (default 64 MiB) and reports
  `file_size`, `examined_bytes` and `truncated`; generic `--payload-file`
  input is rejected before allocation when it exceeds `limits.max_body_len`
  (#18).
- Dashboard loopback bind validation and the tokenless Origin gate share one
  loopback predicate covering `127.0.0.0/8`, `::1` and `localhost` (#19).
- The container image binds `0.0.0.0:8080` with a required mounted bearer-token
  file, matching its `EXPOSE 8080` declaration (#21).

### Fixed

- Release consumer checks reject WASM packages and native GStreamer plugins
  whose embedded versions differ from release provenance, even when archive
  checksums match. CI runs the release-checker safety regressions without writing
  bytecode into the clean source snapshot needed by archive assembly.
- `scan --follow-input-symlink` help now describes the flag as enabling the
  top-level symlink target and states the default rejection (#20).

## 0.9.1 — 2026-11-09

### Added

- OTS interval-bounds, configured proof-directory publication, and `OtsSettings`
  conversion/validation regressions, including invalid settings that must not be
  bypassed when the feature is disabled.

### Changed

- XOR shard reconstruction validates every index and then XORs directly; the
  redundant canonical sort added an allocation and ordering work without
  affecting the result (XOR is commutative).
- CI runs with top-level `contents: read`, `persist-credentials: false` on every
  checkout, and `pull-requests: write` only on the gitleaks job.
- CI helper installs pin `cargo-audit 0.22.2`, `cargo-deny 0.20.2` and
  `cargo-fuzz 0.13.2` with `--locked`; the lint job explicitly installs stable.

### Fixed

- The real-H264 CI job installs ffmpeg (with libx264), so the learned test
  exercises an actual codec instead of returning early. Dependabot now ignores
  the `dtolnay/rust-toolchain` ref because it is the declared MSRV gate.

### Removed

- Unused private CLI wrappers `encode_multi_frame_file` and `cmd_verify::run`,
  which duplicated signing/orchestration logic and emitted an older unwrapped
  result shape.
- Dead SPA pair-histogram scaffold locals in `steganalysis`.

### Documentation

- Closed superseded roadmap entries for SUR-003, DOC-003/DOC-004 and the
  golden-vector freeze; the later completion notes are the current record.

## 0.9.0 — 2026-11-08

### Added

- Exact sequential generic RGB/PCM CLI `capacity`, including public metadata,
  optional real signing overhead and effective limits in the JSON envelope.

### Fixed

- Preserve unavailable statistical analysis as inconclusive; report detector,
  traversal and decode budgets separately from positive evidence. Scan opens
  are descriptor-relative/no-follow; revocation updates use a stable companion lock.
- Bound adaptive selection to the framing-sized best prefix without changing
  stable ordering. Enforce compression admission and locator/placement
  consistency; nested decoding expands only explicit parent-linked children.
- Guard native video spans against actual mapped memory before dependency
  slice access. File helpers require explicit overwrite intent, reject aliases,
  and privately stage output until successful EOS; output directories remain trusted.
- Share OTS verification/upgrade lifecycle, avoid calendar contact for completed
  Bitcoin proofs and preserve original receipts during upgrade publication.
- Keep dashboard encode ownership across decode disconnects, reject stale
  current-epoch cache results, bind archives at submission and count audio once.
  RTC requests use bounded STGO-framed JSON/base64 with actionable pre-send errors.
- Capture default release source bytes/modes from committed Git objects;
  explicitly dirty snapshots are not commit-bound. Reject duplicate normalized
  archive paths while retaining strict single-member gzip and no-clobber output.

### Migration and qualification

- `process_video_file` / `process_audio_file` require trailing `overwrite: bool`;
  no compatibility overloads. See the compatibility and GStreamer guides.
- Frozen generic protocol-v1 fixtures are unchanged. Historical release entries
  remain historical. Release receipts identify exercised hosts/configurations;
  they are not a general cross-platform or physical-device guarantee.

## 0.8.2 — 2026-11-07

### Fixed

- Stream raw tar output through one Rust gzip encoder instead of allowing BSD
  tar to pad compressed stdout. Archives now end at the gzip trailer: strict
  `gzip -t` succeeds without warnings. Payloads and checksums in prior releases
  remain intact; no published tag or asset is replaced.
- Validate gzip headers, CRC/trailer completion and exact member boundaries
  before reading release tar entries. Truncated trailers, concatenated members
  and trailing padding fail closed.
- Keep a failing-before/passing-after gzip-member regression in the standard
  workspace suites and document the complete host-only release procedure.

## 0.8.1 — 2026-11-07

### Fixed

- Split large CLI argument builders into shared clap `Args` types so debug
  command construction fits the default 1 MiB Windows stack. The executable,
  completions and manuals still use the same schema, without stack-size or
  optimization overrides. A real small-stack parser regression fails before
  the refactor and passes afterward.
- Install the Linux Matroska runtime plugin required by the finite native
  file-rebinding integration scenario instead of silently skipping that test.
- Exercise scan symlink rejection/following with each platform's native file
  symlink API, including Windows, instead of compiling a Unix-only fixture
  into the portable test target.
- Pass the secret-scanner configuration through its supported `GITLEAKS_CONFIG`
  environment variable, removing an unsupported action input.
- Align the isolated fuzz lockfile with the released core version. CI resolves
  that lock with `--locked` and audits both workspace dependency graphs.
- Count both struct and tuple command variants in executable project status.
  Command names, arguments, JSON envelopes and frozen STG3 packet bytes are
  unchanged.

## 0.8.0 — 2026-11-07

### Security and correctness

- Signature format v4 binds media kind, lengths, frame index and audio presence
  without partition collisions. Ed25519 verification rejects weak keys; trusted
  signer pins and revocation failures are enforced. Older media must be re-encoded.
- Legacy encryption uses a fresh 128-bit packet identifier rather than repeating
  nonces across equivalent plaintexts. Secret temporaries are zeroized and JSON
  cannot silently discard generated recovery keys.
- Generic packet readers reject inconsistent flags/descriptors, unknown critical
  semantics, duplicate/suffixed layouts and excessive KDF/nesting work before
  expensive reversal. Frozen STG3 v1 wire bytes remain unchanged.
- Real bounded OpenTimestamps calendar/upgrade/Bitcoin verification replaces
  fabricated success. Fresh submissions use standard nonce blinding while proofs
  remain rooted at SHA256(file). Pending is not confirmed; Esplora is a trusted
  provider, not independent full-node validation.
- ZIP/OOXML/PDF/Unicode scanning handles adversarial offsets, comments, encodings,
  references and resource limits without claiming an incomplete scan is clean.
  RS analysis reports scoped synthetic evidence, not calibrated natural-image rates.
- Secret scanning inherits provider rules across source, documentation,
  workflows and tests. Managed signing and verification enforce built-in
  revocations independently of the local registry. See [Security](../security.md).

### Media and interfaces

- Keyed integer-QIM spread-spectrum modulation replaces fragile host-correlation
  modulation. Re-embed older SS carriers; no universal codec-survival claim.
- Correct packed/padded/planar geometry, channel ownership, short-buffer handling,
  adaptive capacity, learned-parameter rejection and full overlay preflight.
- Native bridges preserve timing/caps/padding, drain EOS and propagate bus errors.
  File signing delivers RGB Matroska and whole-selection PCM WAV. Managed CLI
  files publish atomically without clobber; configured input, geometry, device
  identifiers and audio key precedence are effective. Unsupported live crypto
  fails before startup; explicit test mode never masquerades as a camera.
- Native elements propagate malformed packets and mismatched strength/placement
  configuration as pipeline errors instead of silently delivering unembedded
  buffers with clean EOS. Insufficient-capacity buffers retain explicit skips.
- Dashboard recordings contain actual signed PNG/WAV artifacts and manifests,
  not lossy previews or unsigned microphone input. Identity, policy, revisions,
  authentication/origin boundaries, worker admission and stop/restart are explicit.
  Unavailable Ethereum/QR/overlay controls no longer imply implemented provenance.
- CLI command parsing, five shell completion formats and all manual pages share
  one schema. Safe atomic outputs, explicit config failures, trusted verification
  and semantic exit codes replace silent overwrite/success paths.
  Generated manuals use stable revision metadata and valid roff headers.
- Generated WASM bindings reject invalid original JavaScript numbers before
  narrowing, support all four strengths and raised limits, and expose exact
  decimal-string `u64` fields in `steganographer.packet-report.v2`.
- Rust MSRV increases to 1.91 for current RTC/codec dependencies. CI checks the
  locked all-feature floor, actual JS bindings, immutable vectors and eight
  seeded sanitizer targets with reachable packet/carrier inputs. Container build
  and runtime share Bookworm; the builder includes native C++/assembly tooling.

### Release engineering

- Source-bound release tooling builds host-specific portable/native CLI/plugin
  and Node/web WASM archives from a frozen source snapshot. Inventories, feature
  metadata, provenance and checksums accompany no-clobber output directories.
  Prior candidates remain immutable; unsupported hosts are not claimed as tested.
- Packaged validation rejects checksum corruption even under optimized Python
  and isolates GStreamer discovery so an installed plugin cannot mask a broken
  packaged library.
- Additional revocation files share one normalized codec and one per-command load.
  Explicit missing defaults and malformed policy fail closed; raw key ingestion
  uses fixed-size decoding and zeroized secret temporaries.
- Dashboard router construction is fallible and shared processing/verification
  entry points enforce known-compromise policy rather than relying only on the
  convenience server wrapper.
- The real docxplus consumer migrates analysis JSON to the current envelope's
  `result` while preserving its public analysis API.

Earlier dated notes below record this release's development history; current
contracts and migration requirements are in README and docs/compatibility.md.


### Added (2026-09-22 final round)

- **JSON v1 envelope (`SUR-003`).** Every command's `--format json`/`jsonl`
  output is now wrapped in the `steganographer.cli/v1` envelope
  (`schema`/`command`/`status`/`result`/`warnings`/`errors`/`timing`/`tool`),
  with a global `--schema-version` flag. Plain-mode output is unchanged.
  Exit codes finalized to the plan table: 0 success / 1 usage+config /
  2 packet-not-found / 3 verification failed / 4 findings-threshold /
  5 inconclusive (truncated scan) / 6 internal error.
- **OOXML deep analysis (`DOC-003`).** pptx slides/notes, xlsx
  sharedStrings/worksheets, and docx headers/footers now run through the
  Unicode/text detectors; media-entry anomalies flagged.
- **PDF structural scan (`DOC-004`).** Bounded hand-rolled PDF tokenizer
  (no rendering, no JS execution): embedded files, JavaScript/OpenAction/
  Launch, dangerous URI schemes, /Crypt and stacked filters, trailing data
  after %%EOF, oversized /Length claims, string-channel text detection over
  decoded (incl. inflated) streams. Zero new dependencies.
- **Learned-watermarking H.264 acceptance eval (`learned-eval` feature).**
  Real openh264 encode/decode roundtrip (QP 24–28): **0.00% BER across all
  8 payloads** — the < 5% acceptance is met. At the CRF~28-equivalent
  QP 26–30 window the committed weights measure 6.45% BER — closing that
  fully requires retraining against real-codec quantization. Per-frame
  CPU: ~82 ms embed + ~154 ms extract in debug (release gate 50 ms).
- **Golden vectors frozen (`QUA-003`).** `testdata/packets/` labels moved
  to stable (owner-approved); CI gains `immutability` (vector/corpus drift
  gate), `test-windows`, and `packaging-metadata` jobs.
- **Compatibility policy** (`docs/compatibility.md`): SemVer, wire-format,
  golden-vector, deprecation, and MSRV rules.
- **Dashboard verify worker + WebRTC verification fix.** Frame verification
  moved off the intake critical path to a bounded async worker (drop-oldest,
  cap 4); both WS and WebRTC data-channel paths verify through it. The
  WebRTC pump signed frames with per-session throwaway keys — every frame
  failed verification; it now signs with the session-wide signer. Measured
  live (headless Chromium, 720p, 60 ms sign interval): **8.3 fps, 84/84
  verifications passing, sign 11.5 ms / verify 42.7 ms** — verification and
  latency acceptance met; the 15 fps target needs further encode-path work
  (honest shortfall recorded in TODO.md).
- **`--password`/`--password-file` on packet encode/decode/extract**
  (Argon2id KDF transform, PKT-007 slice landed this round), `scan
  --profile/--follow-input-symlink`, `[limits]`/`[profiles]` config tables,
  and the `steganographer-wasm` crate (WASM-001) were landed in the
  2026-09-21 continuation commits included in this release train.

### Added (2026-09-21 continuation round)

- **Argon2id password-KDF transform (`PKT-007`).** Generic packet bodies can
  now be encrypted with a key derived from a human-chosen password via
  Argon2id (RFC 9106 parameters in `password.rs`). `transforms` gains
  `apply_with_password` / `reverse_with_password` and the critical
  `TRANSFORM_KDF_ARGON2ID` descriptor (id 5; pinned 27-byte layout: salt,
  memory, iterations, lanes, output length) recorded ahead of the AEAD
  descriptor it feeds; a KDF descriptor without the password fails closed.
  CLI wiring: `encode`/`decode`/`extract` gain `--password`/`--password-file`,
  mutually exclusive with explicit encryption/decryption keys.
- **Full bounded nested decode (`PKT-009`).** The nesting scaffold became a
  real decoder: `GenericPacket::decode_nested` expands `FIELD_PARENT_ID`
  chains up to `max_nesting_depth` (3) and `max_aggregate_nested_bytes`
  (64 MiB), with cycle detection and a typed `NestedLevel` chain
  (outermost first) plus the innermost logical payload.
- **Forensic detector registry + calibration corpus (`FOR-001`, QUA
  calibration).** `forensics::detector_registry()` documents every scan
  detector with stable IDs, summaries, byte/time budgets, false-positive
  limits, and calibration mapping; `testdata/corpus/` +
  `tests/calibration.rs` pin benign/triggered outcomes for each ID.
- **OOXML/WordprocessingML container scanning (`DOC-001`/`DOC-002` slice).**
  New dependency-free `forensics/ooxml` module: in-memory ZIP reader with
  hostile-input budgets (4096 entries, 64 findings, 4 MiB/entry + 8 MiB/package
  inflate caps — zero new dependencies), `ZIP_TOPOLOGY` inventory
  (observation only), DOC-001 package anomalies, and DOC-002 concealment
  detection in `word/document.xml`; `scan_bytes` surfaces `container_findings`
  and the `scan` CLI reports them.
- **`SUR-006` profiles/`[limits]`.** Optional `[limits]` (7 `DecodeLimits`
  overrides) and `[profiles.<name>]` (`limits` + `scan.detectors`) TOML
  tables with `config check` validation; `scan --profile <name>` applies a
  profile's detector selection and limits.
- **Scan symlink policy + options.** Top-level symlinked `scan` inputs are
  now rejected by default (usage error); `--follow-input-symlink` opts into
  scanning the link target, and `--profile <NAME>` selects a config profile.
- **`steganographer-wasm` crate (`WASM-001`).** Browser-local facade over
  core with wasm-bindgen exports cfg-gated to `wasm32`: packet encode/decode,
  RGB + PCM S16LE embed/extract, forensic scan, and JSON-overridable decode
  limits; core is used with `ots`/`reqwest` and `ethereum` features off.
  9 native integration tests.
- **WebRTC dashboard transport.** New WHIP-style `POST /api/webrtc/offer`
  (auth-gated, non-trickle ICE, data-channel media, no RTP tracks) plus
  `LiveConfig.transport` (`websocket` | `webrtc`, default `websocket`);
  data-channel frames reuse the WebSocket size caps and the shared
  sign → embed → verify pipeline, with automatic WebSocket fallback and a
  peer-connection reaper. In-process two-PeerConnection tests cover
  signaling + the real endpoint round trip.

### Changed (2026-09-21 continuation round)

- **Statistical detector results are observations, never verdicts alone.**
  `ForensicScan::detected` is set only by content-derived evidence (inline
  magic, Unicode/text findings, DOC-002 concealment); chi-squared,
  sample-pairs/SPA, RS, entropy, file family, ZIP topology, and DOC-001
  topology anomalies accompany the verdict but never trigger it. The `scan`
  exit-code semantics are unchanged (0/1/2 as documented).

### Fixed (2026-09-21 continuation round)

- **Docs counts synced to the 2026-09-21 canonical Tests line** — workspace
  602 → 665 (core 506 = 381 unit + 125 integration incl. golden vectors +
  calibration; CLI 68; dashboard 58; GST 24; WASM 9), plus stale module/file
  counts and the new fifth crate, refreshed across root/crate AGENTS.md,
  README, and `docs/`.

### Added (2026-09-20 deep-review round)

- **Real FIPS 204 ML-DSA (security incident fixed).** `MlDsaBackend` and the
  ML-DSA half of `HybridBackend` previously did NOT implement ML-DSA despite
  advertising FIPS 204: `sign()` produced a keyed BLAKE3-XOF expansion of the
  32-byte private seed and `verify()` re-derived that value — a symmetric MAC
  requiring the *private* seed, with a decorative "public key" that could not
  verify anything. The backends now perform real ML-DSA via the RustCrypto
  `ml-dsa` crate (v0.1.1, pure Rust, not independently audited) with
  deterministic Sign/Verify and seed-based key generation; key derivation was
  validated against 75 NIST ACVP keyGen vectors and 45 sigVer vectors.
  New `MlDsaVerifier` / `HybridVerifier` provide public-key-only verification.
  **Impact:** payloads signed with the pre-0.8 fake "ML-DSA" scheme are MACs
  over the private seed and cannot be verified publicly — re-sign them.
  Ed25519-only payloads are unaffected; ML-DSA signature/public-key layouts
  now follow the FIPS 204 encoded sizes (2,420/1,312, 3,309/1,952, 4,627/2,592).
- **`extract` CLI subcommand (`SUR-002` slice).** Recovers the generic packet
  payload from a carrier to `--output`, with overwrite refusal (`--force`
  overrides), output-filename sanitization, keyless transform reversal, and a
  BLAKE3 digest report. Closes the roadmap v0.8.0 "separate decode, verify,
  scan, and extract semantics" item together with the new exit-code contract.
- **Semantic exit codes (roadmap v0.8.0 contract).** `verify` reports status
  `invalid` as exit 3; decode/extract report "no valid generic packet found"
  as exit 2; usage errors (unknown `--stego-type`, `--hash-algorithm`,
  `--log-level`, `--method`, `--bits`, unavailable `--backend`, bad scan
  `--input` shape) exit 2; runtime/I-O errors exit 1. `verify --format json`
  now emits exactly one JSON document (OTS verification folded into the
  result), and JSON output never serializes secret key material
  (`encryption_key_hex` / `embedding_key_hex` are omitted; plain mode still
  hands the user their keys).
- **Unicode/text steganography detectors (`FOR-005`).** New
  `steganographer_core::unicode_text` adds zero-width, variation-selector,
  bidi-control, whitespace-anomaly, and homoglyph-suspect detectors with
  stable IDs and evidence offsets; `forensics::scan_bytes` surfaces
  `text_findings`, and the `scan` CLI includes them in plain/JSON output.
- **Interleaved keyed placement (`PLC-001`).** New `InterleavedSchedule`
  (coprime-stride affine map, O(1) memory) plus `KeyedInterleavedSpatialLsb` /
  `KeyedInterleavedAudioSpatialLsb` carriers with `PLACEMENT_INTERLEAVED=3`;
  keyed and interleaved slot orders never coincide (distinct domain labels).
- **Alpha golden-vector corpus (`QUA-003` partial).** `steganographer-core/
  tests/golden_vectors.rs` + `testdata/packets/` pin packet/placement/carrier
  vectors (untransformed, AEAD, keyed, keyed-interleaved, deflate+sign) with
  SHA-256 sidecars and an immutability drift gate; fixtures are labeled
  alpha-provisional and materializable via
  `cargo test -p steganographer-core --test golden_vectors -- --ignored`.
- **Nesting scaffold (`PKT-009` partial).** Envelopes gain the optional
  `FIELD_PARENT_ID` field and `DecodeLimits` gains `max_nesting_depth` (3) /
  `max_aggregate_nested_bytes` (64 MiB) plus a `check_nesting` entry point for
  a future recursive decoder.

### Changed (2026-09-20 deep-review round)

- **Spread-spectrum modulation is now deterministic differential QIM.**
  Every adjacent pixel/sample pair's difference is forced to
  `sign × 2 × amplitude` along the pair's PN direction, so extraction noise
  cancels exactly instead of merely to adjacent-pixel differences — bit
  recovery is now exact on arbitrary-texture carriers (the previous additive
  scheme misread ~20-35% of bits on non-constant carriers).
  **Compatibility:** carriers embedded with the pre-0.8 absolute-correlation
  or additive-pair modulation no longer extract — re-embed.
- **AEAD nonce derivation hardened.** The generic-packet ChaCha20-Poly1305
  nonce is now derived from the packet id (`BLAKE3(salt ‖ packet_id)[..12]`)
  instead of trusting the public locator nonce, eliminating the 32-bit-salt
  collision risk for a key reused across packets. Wire layout is unchanged;
  ciphertext bytes for identical inputs differ (no frozen vectors existed).
- **Key hygiene.** `EncryptionKey` / `DerivedKeys` zeroize on drop
  (`zeroize` crate); `EncryptionKey::to_hex` is redacted by default with an
  explicit opt-in `expose_hex()`.
- **Protocol consistency.** `GenericPacket` decode/encode now enforce
  flag ⇔ transform-descriptor consistency (`FLAG_ENCRYPTED` ⇔ AEAD,
  `FLAG_PAYLOAD_SIGNED` ⇔ signature transform); unknown non-critical TLV
  fields are preserved on decode→encode round-trip instead of silently
  dropped; the packet codec enforces caller-configured limits on encode
  symmetric with decode.

### Fixed (2026-09-20 deep-review round)

- **Transform-pipeline DoS bounds.** `ecc_decode` no longer eagerly
  allocates from unauthenticated ECC descriptor sizes (geometry must match
  the encoded stream before any allocation — kills the 4 GiB allocation);
  `original_len` is bounded by `DecodeLimits::max_original_len` before
  transform reversal (kills the DEFLATE 2^40-expansion bomb);
  `deflate_decompress` enforces a 64 MiB hard output ceiling.
- **Keyed-carrier panic on hostile carriers.** A carrier of exactly the
  recognition-tag length no longer panics in `KeyedPermutation::new(0)` —
  both keyed and interleaved embed/extract return typed `NoPacket` /
  `InsufficientCapacity`.
- **Embed-side descriptor validation.** `SpatialLsb` / keyed carrier embeds
  now validate the packet's placement/kernel descriptors symmetrically with
  extraction, so a sequential-described packet can no longer be keyed-embedded
  into an artifact no extractor accepts.
- **Legacy kernel component policy (`FMT-002`).** `adaptive` and `lsb_video`
  no longer treat the alpha channel of RGBA8/BGRA8 carriers as embedding
  candidates; alpha bytes stay untouched (round-trip tests pin this).
- **Dashboard hardening.** All four WebSocket upgrades now gate on Origin
  (cross-origin → 403) and, when an auth token is configured, on
  `?token=` / `Sec-WebSocket-Protocol: bearer-<token>` (→ 401); decode
  handlers perform REAL signature verification against a session-wide signer
  (previously any extracted payload rendered "Signature Verified");
  `POST /api/config` validates `lsb_bits`/`opacity`/`sign_rate_ms` (400);
  audio WS inputs are sanity-capped; WS messages are capped at 4 MiB / 1 MiB
  frames with 4096×4096 image decode limits; `POST /ots/verify` requires auth
  like every other mutating endpoint; the UI sends the Bearer token it
  ingests from `?token=`; docs-tab markdown is sanitized with DOMPurify,
  mermaid runs at `securityLevel: 'strict'`, and CDN scripts carry SRI.
- **GStreamer element fixes.** `stegovideo` embeds stride-safely (packet bits
  land only in pixel bytes, never row padding; wire format identical to the
  CLI pixel-only stream); pad templates are restricted (video: packed
  RGB/BGR/RGBx/BGRx/XRGB/XBGR; audio: S16LE interleaved) so unsupported caps
  fail loudly at negotiation instead of silently passing through unembedded;
  invalid `packet-hex` warns instead of silently disabling embedding;
  `audio_filter` validates S16LE/interleaved caps, sets AppSrc caps, and no
  longer deadlocks on pipeline errors; `video_filter` no longer drops frames
  or stalls on unsupported formats; property changes reset the frame counter
  with per-reason once-only warnings.
- **CLI argument validation.** Unknown `--hash-algorithm`, `--stego-type`,
  `ots --method`, `--log-level`, and `verify --bits` values now error (exit 2)
  instead of silently falling back (a `--hash-algorithm` typo between encode
  and verify previously produced nondeterministic verification failures);
  `verify` rejects unknown stego types instead of reporting `no_signature`
  with exit 0; `ots verify --proof` defaults to `<input>.ots` as documented;
  `verify` gained `--revoked-list <PATH>`; multi-frame verify shard-length
  truncation behavior documented.
- **status.sh portability.** The subcommand-count grep used `\s`, which BSD
  grep (macOS) does not support in ERE — the count could print 0 and the
  `--check` gate could claim doc drift that did not exist. Now
  `[[:space:]]`.


### Added (2026-09-02 round)

- **Native GStreamer plugin packaging + `stegoaudio` element + keyed placement
  (2026-09-02 round).** `steganographer-gst` now builds as a loadable plugin:
  `crate-type = ["cdylib", "rlib"]` plus a `gstreamer::plugin_define!` entry
  named `steganographer_gst` (the loader derives
  `gst_plugin_<file-stem>_get_desc` from the dylib file name, so plugin name
  and file stem must agree). Both elements gained `metadata()` and
  `pad_templates()` (any-caps sink/src; missing templates made the registry
  refuse the factories). New `stegoaudio` in-place `BaseTransform` embeds
  pre-encoded packets into interleaved S16LE PCM via
  `carrier::AudioSpatialLsb` (sequential) or `KeyedAudioSpatialLsb`
  (`key-hex` set). `stegovideo` honors `key-hex` too: keyed placement is
  computed inside the element through the core keyed carriers; element state
  mutexes migrated to `parking_lot` per repo rule. `clear-payload` actually
  clears now — the previous branch embedded an empty packet, which writes
  zero bits and was a no-op (keyed mode warns once and keeps re-embedding).
  Acceptance verified on GStreamer 1.28.6: `gst-inspect-1.0 stegovideo` /
  `stegoaudio` list properties from the cdylib, and a live
  `gst-launch-1.0 audiotestsrc ! stegoaudio packet-hex=… ! filesink` run
  decodes back to the original payload via
  `decode --stego-type lsb_audio --input-format raw_s16le`. Tests: gst suite
  7 → 15 (elements/audio-element unit tests, keyed divergence tests, and
  `tests/gst_roundtrip.rs` wire-format decode check; workspace total 472 →
  480).
- **Native GStreamer element `stegovideo` (first slice).**
  `steganographer-gst` now ships a real in-place `BaseTransform` subclass
  instead of only a registration stub: negotiation captures the `VideoInfo`,
  buffers are transformed in place (`AlwaysInPlace`, IP-on-non-writable), and
  a `key-hex` property carries the 32-byte hex key with validation and tests.
  `register_elements(plugin: Option<&mut Plugin>)` registers the element both
  for cdylib plugin loading and direct application registration.

- **Native GStreamer element `stegovideo` (payload embedding slice).**
  The element now embeds pre-encoded generic packets directly into video
  frames in place. New properties: `packet-hex` (hex-encoded packet bytes),
  `bits-per-unit` (1-4, default 1), and `clear-payload` (stop embedding and
  clear packet slots after the first delivery frame). Embedding routes through
  the core `carrier::SpatialLsb` kernel, so the wire format is identical to
  the CLI `packet encode`/`packet extract` path — output verifies unchanged.
  Packed single-plane RGB/BGR/RGBx/BGRx/XRGB/XBGR formats are supported;
  other formats and undersized frames pass through unembedded with a
  once-only warning. Tests: property round-trip, hex decoding, format
  allowlist guard, and an end-to-end packet round-trip through the core
  extractor (gst suite now 6 tests).

### Changed

- **`register_elements(plugin: Option<&Plugin>)`** now takes a shared
  plugin reference (gstreamer-rs 0.23 `Element::register` signature);
  application callers pass `Some(&plugin)` unchanged.

### Fixed

- **`stegovideo` clear-payload no-op.** The post-first-frame clear path
  called `embed_packet(frame, &[], config)`, which writes nothing; frames
  advertised as cleared kept their prior LSB content. The element now zeroes
  the exact sequential slot footprint (first `packet_len * 8 / bits` units)
  and refuses the combination with keyed placement (permutation-scattered
  slots cannot be cleared without the key schedule) with a one-time warning.
- **README test table drift.** Tests table said "Total 474" against a 472
  canonical count; all README/AGENTS counts now defer to the canonical
  AGENTS.md Tests line (480 after this round).

- **Clippy `-D warnings` gate restored under Rust 1.98.** The new
  `clippy::chunks_exact_to_as_chunks` lint (warnings-on-by-default, promoted to
  errors by the CI `-D warnings` gate) fired on eight constant-chunk loops
  across `steganographer-core` (`mdct_audio`), `steganographer-cli`
  (`carrier_binding`, `cmd_encode`, `cmd_verify`, `media_io`),
  `steganographer-dashboard` (`ws_handler`), and `steganographer-gst`
  (`audio_filter`). All were migrated from `chunks_exact`/`chunks_exact_mut`
  to `as_chunks`/`as_chunks_mut`; no behavior change (full workspace test run:
  467 passed / 0 failed before and after).
- **`deny.toml` repaired for current cargo-deny.** The config had not kept up
  with cargo-deny's schema changes: `[sources]` used removed keys
  (`allow-registry`/`deny-git`) and the file failed to deserialize at all,
  meaning `cargo deny check` — a CI job — could never have passed in its
  presence. Migrated to `unknown-registry = "warn"`, replaced removed
  `[advisories]` keys (`version-scope`, `deny`, `warn`) with the supported
  schema, added the licenses now required by the dependency graph
  (`BSD-2-Clause`, `NCSA`, `CDLA-Permissive-2.0`, `MPL-2.0`, `CC0-1.0`,
  `Apache-2.0 WITH LLVM-exception`), and ignored RUSTSEC-2024-0436 (`paste` is
  unmaintained but transitive via gstreamer-rs; no vulnerability). Verified:
  `cargo deny check` → advisories ok, bans ok, licenses ok, sources ok.

- **`verify --bits auto` now detects the correct LSB strength and reports
  `valid`.** When the encoder used a non-default LSB strength (e.g. `--bits 2`),
  auto-detection tried each candidate `[1,2,3,4]` and returned the *first* that
  merely parsed a magic-matching buffer. That buffer could come from the wrong
  strength, so carrier canonicalization masked the wrong low bits and the
  signature hash never matched — every `encode`/`verify` round-trip reported
  `"status": "invalid"`. Auto-detection now *verifies* each candidate against
  the public key and returns the strength that genuinely validates (falling back
  to magic-only only when no key is supplied). Added
  `test_lsb_video_encode_verify_roundtrip_with_ecc_auto_bits` pinning the
  `--bits 2` + `--ecc` case.

  The `v0.7.0` change from `ALPHA = 2` to `ALPHA = 3` altered the Reed-Solomon
  evaluation points, but `SignaturePayload::FORMAT_VERSION` was left at `2`. A
  payload written by a pre-`v0.7.0` build is stamped `FORMAT_VERSION = 2`, so a
  `v0.7.0` reader accepted it (`has_valid_magic` passed) and then decoded it with
  the *wrong* evaluation points — producing corrupted output rather than an error.
  Bumped `FORMAT_VERSION` to `3` so older payloads are now rejected loudly by both
  `has_valid_magic` and `from_bytes`. There is no in-place migration path
  (re-encode from source media).

- **OpenTimestamps verification now fails closed.** `parse_verify_response`
  previously defaulted `verified` to `true` whenever the endpoint returned an
  HTTP 200 that carried no explicit `verified` / `status` / `success` field — an
  error-shaped body (e.g. `{"error": "not found"}`) or any non-JSON plain-text
  response would be reported as a confirmed on-chain attestation. The parser now
  requires an *affirmative* success signal; ambiguous or non-JSON responses
  report `verified: false`. Added `parse_verify_response` tests pinning the
  fail-closed behavior.

- **`verify --bits auto` canonicalizes audio with the audio mask.** Auto LSB
  detection for `lsb_audio` routed through the video carrier-binding path, so
  public-key–confirmed detection silently failed for audio and fell back to the
  first magic-matching strength. `verify_extracted_bits` now takes the real
  `stego_type` and canonicalizes with the matching low-bit mask.

- Removed dead `candidate_has_valid_signature` / `has_signature_payload` helpers
  (superseded by `verify_extracted_bits`) — clears unused-function build
  warnings from `cargo build --all-targets`.

- **Doc/CI accuracy sweep.** The test-count badge and every test summary
  (`README.md`, `AGENTS.md`, per-crate `README.md`/`AGENTS.md`, `docs/README.md`,
  `docs/getting-started.md`, `docs/contributing.md`) drifted from the real
  count — 311 claimed versus 434 actually passing (core 377 = 264 unit + 113
  integration, CLI 32, dashboard 23, gst 2). The CI badge job counted
  `#[test]` attributes with `grep`, which misses `#[tokio::test]` and
  macro-generated tests, so it could never converge on the real number. It now
  sums `cargo test --workspace` result lines. Also fixed the stale CLI
  subcommand count (13, including `ots`) and the `run.sh` info text.

### Added

- **Forensic `scan` command and structural detectors (`FOR-001`/`FOR-002`/
  `FOR-003`/`SUR-005`).** New `steganographer_core::forensics` adds Shannon
  entropy, magic-byte file-family identification, and inline `STEG`/`STG3`
  embedded-magic probes; `scan_bytes` combines them with the existing
  statistical detectors. A new `scan` CLI subcommand runs the combined scan
  over a file or a directory with bounded, non-following recursion, explicit
  truncation, and `plain`/`json`/`jsonl` output. Exit codes are deterministic:
  `0` clean, `1` findings, `2` usage error.
- **Exact generic-packet capacity in `info` (`SUR-004`).** `info` now reports
  `generic_max_packet_bytes` and `generic_usable_units` using the same
  descriptor/slot math as the encode/decode kernels, and `--embedding-key`
  reports keyed-placement capacity (subtracting the recognition-tag units).
- **Post-write verification (`FMT-005`).** Generic packet `encode` now re-reads
  the written carrier and re-extracts it with the same kernel to confirm
  byte-identical packet recovery, so a writer that silently alters carrier LSBs
  fails the command instead of producing a corrupt output. `--no-verify-write`
  skips the check.
- **WAV generic-packet vertical slice (`FMT-004` / audio `KER-001`).** The
  generic packet carrier now supports PCM S16 WAV and raw S16LE audio. New
  `AudioSpatialLsb` and `KeyedAudioSpatialLsb` carriers interpret the byte
  buffer as interleaved little-endian 16-bit samples (one carrier unit per
  sample; only the low byte's LSBs change, so high bytes are untouched), and
  `CarrierDescriptor` gains a `PcmS16Le` kind with a 2-byte unit stride.
  Generic `encode`/`decode` accept `--stego-type lsb_audio` (sequential or
  keyed via `--embedding-key`), preserve the source WAV spec on write, and
  reject odd-length sample buffers. Wrong/missing keys still report `NoPacket`
  indistinguishably.
- **Keyed placement and keyed locator (`PKT-008` / `PLC-002`).** New
  `steganographer-core::placement::KeyedPermutation` is an O(1)-memory keyed
  permutation (balanced Feistel over the next power-of-two domain with cycle
  walking) that covers every carrier slot exactly once under a 32-byte key.
  `KeyedSpatialLsb` (in `carrier`) derives domain-separated locator/placement
  subkeys from an embedding key (`kdf::derive_locator_key` /
  `derive_placement_key`), writes a short keyed recognition tag to the canonical
  bootstrap slots, and spreads the whole packet over keyed-permuted positions.
  A key-less scanner sees no `STG3` magic (privacy), and a wrong/missing key
  reports `NoPacket` indistinguishably. Generic `encode`/`decode` gain
  `--embedding-key` / `--embedding-key-file` and report `keyed` placement;
  packets record `PLACEMENT_KEYED` and set `FLAG_KEYED_LOCATOR`.
- **GStreamer is now feature-gated behind the CLI's `gst` feature (on by
  default).** `steganographer-gst` and the `gstreamer` crate are optional
  dependencies of `steganographer-cli`; the `video`/`audio` subcommands (and
  their modules) compile only when `gst` is enabled. Building with
  `cargo build -p steganographer-cli --no-default-features` produces a
  GStreamer-free binary that keeps the offline `encode`/`decode`/`verify`/
  `keygen`/`info`/`analyze`/`derive`/`revoke`/`config`/`dashboard`/`ots` and
  generic-packet surfaces — unblocking `cargo install` on hosts without
  GStreamer dev libraries. CI now builds the CLI `--no-default-features` to
  keep the gate honest.
- **Generic packet transform pipeline (`PKT-004` slice).** New
  `steganographer-core::transforms` applies opt-in Ed25519 payload signing,
  DEFLATE compression, ChaCha20-Poly1305 AEAD encryption, and chunked
  Reed-Solomon error correction to a generic packet body, records the ordered
  `TransformDescriptor`s in the envelope, and sets the `FLAG_PAYLOAD_SIGNED` /
  `FLAG_COMPRESSED` / `FLAG_ENCRYPTED` / `FLAG_ERROR_CORRECTED` locator flags.
  The sign transform records the public key + signature (96 bytes) over the
  logical payload so a decoder can attribute it to an identity; the AEAD
  ciphertext is bound to the packet identity (id + kind + length) as
  associated data and seeded with the packet nonce, so a fresh packet never
  reuses a nonce. Chunked RS lifts the 255-symbol codeword ceiling so arbitrary
  payloads are covered, and compression is recorded only when it actually
  shrinks the payload. `encode --signing-key/--compress/--encrypt/--ecc` and
  `decode --decrypt` now round-trip transformed generic packets; unknown
  critical transforms, missing decryption keys, and invalid signatures fail
  closed.
- **Argon2id password-based key derivation (`PKT-007`).** New
  `steganographer-core::password` module stretches human-chosen passwords with
  Argon2id (RFC 9106) into a high-entropy master secret, then reuses the
  existing domain-separated BLAKE3 `kdf::derive_all` for the signing/encryption/
  embedding keys. Defaults are OWASP minimums (19 MiB, 2 iterations, 1 lane);
  `Argon2Params::validate` enforces the algorithmic floor while
  `meets_recommendation` exposes the stronger policy floor. The `derive` CLI
  command gains `--password` / `--password-file` / `--password-stdin` plus
  `--salt` / `--argon2-memory` / `--argon2-iterations` / `--argon2-parallelism`,
  and warns when parameters fall below the recommendation.
- `multi_frame::reconstruct` now validates that shards form a complete,
  non-duplicated n-of-n cover (unique in-range `shard_index`, consistent
  `total_shards`) and XORs in canonical shard order, so a duplicate/missing
  shard is a clear error rather than a silent XOR-to-garbage. The module
  docstring was corrected: it is XOR n-of-n sharing, **not** Shamir's Secret
  Sharing (there is no `k < n` threshold recovery).
- `error_correction` tests `alpha_is_primitive` and
  `evaluation_points_are_distinct_at_max_length` — guard against `ALPHA` ever
  regressing to a non-primitive element (its multiplicative order must be exactly
  255). `round_trip_at_real_payload_size` pins the 104-byte signature payload
  that broke when `ALPHA` was non-primitive.
- `crypto` tests `stale_format_version_payload_is_rejected` and
  `current_format_version_is_accepted` — tripwire ensuring a stale-version payload
  is rejected and the current version accepted.

## [0.7.0] — 2026-07-30

### Added

- **OpenTimestamps attestation (opt-in).** New `steganographer-core` OTS module
  (`OTSClient`, `OtsConfig`, `ots_handler`) anchors BLAKE3 Merkle roots to the
  Bitcoin or Ethereum blockchain via the OpenTimestamps REST API, giving every
  signed stego segment an independently verifiable "this existed at time T"
  proof that is orthogonal to the Ed25519/secp256k1 authorship signature. OTS
  is disabled by default and degrades gracefully — an unreachable calendar
  server reports `unavailable` (HTTP 503) and never blocks the stego pipeline.
- **`ots` CLI command group** — `steganographer ots stamp [--method bitcoin|ethereum]`
  and `steganographer ots verify` submit a digest to a calendar server, persist
  the returned `.ots` proof under the configured `proof_dir`, and verify proofs
  later. Both support `--format plain|json` output.
- **Dashboard OTS endpoints** — `GET /ots/status`, `POST /ots/stamp`, and
  `POST /ots/verify` expose the OTS client to the web UI, backed by
  `static/js/ots.js` and a live status panel. The dashboard defaults to
  disabled until a config enables it.
- **Packet envelope OTS extension fields** — `FIELD_OTS_DIGEST` (128),
  `FIELD_OTS_METHOD` (129), and `FIELD_OTS_TIMESTAMP_HEX` (130) carry a small
  attestation reference in the TLV envelope so verifiers can display the
  on-chain timestamp without re-fetching the full `.ots` proof. The full proof
  is never embedded in carrier media.
- **OTS metrics and info-bar indicator** — `StegoMetrics` now tracks
  `ots_proofs_generated`, `ots_verifications_passed/failed`, and the last
  attestation Unix timestamp; the info bar can render an `OTS` badge when
  stamping is active.
- **OTS guide** — `docs/ots-integration.md` documents the trust model, REST
  flow, graceful-degradation guarantees, and CLI/dashboard usage.
- Opt-in generic packet v1 alpha with a fixed 32-byte public locator, bounded
  canonical TLV envelope, CRC32C corruption filter, content digest, typed
  limits/errors, and legacy `SignaturePayloadCodec`.
- Shared carrier descriptors, `EmbeddingConfig`, checked capacity reports, and
  a generic sequential spatial-LSB embed/extract contract.
- `encode --payload-file` / `--payload-text` and the new `decode` command for
  digest-validated generic PNG/raw RGB payload round-trips at one through four
  LSBs. Legacy signed-carrier encoding remains the default.
- Format-aware offline media I/O, deterministic embedding-key flags/files,
  auto-probed verify bit strength, raw RGB dimensions, and combined-analysis
  JSON details.
- Declared Rust 1.88 MSRV CI job and the repository MIT `LICENSE` artifact.

### Changed

- Reed-Solomon decoding now uses 255 distinct GF(2^8) evaluation points and a
  bounded Berlekamp-Welch solver. Active tests cover zero through four symbol
  errors; uncorrectable codewords fail instead of returning best-effort bytes.
- Offline encode/verify inherits payload transforms and keys from configuration
  when the CLI does not override them.
- WAV output preserves its source channel/rate/sample specification, capacity
  uses decoded carrier units, and DCT uses its canonical core implementation.

### Fixed

- Carrier signatures are computed over kernel-canonical bytes so post-embedding
  verification can reproduce the signed carrier digest.
- Spatial LSB output to lossy JPEG and PCM LSB output to lossy audio extensions
  are rejected.
- Audio/spread encode and verify now use the same resolved embedding key.
- Verify no longer hard-codes one LSB, DCT no longer stops at a CLI stub, and
  JSON tests assert exact `valid` status instead of matching `"invalid"`.

## [0.4.0] — 2026-07-23

### Added

- **Key revocation CLI command** — `steganographer revoke --public-key <hex>` adds a
  public key to a JSON revoked-keys list (`keys/revoked.json` by default). The verify
  command can check this list to warn about revoked signing identities. Implements the
  minimum viable key lifecycle system from the Strategic findings.
- **cargo-release workflow** — `release.toml` config for automated version bumps,
  CHANGELOG section moves, tagging, and pushing via `cargo release`.
- **Live test-count badge** — CI job counts `#[test]` attributes and auto-updates the
  README badge on every push to main. Prevents future count drift.
- **`revoke` subcommand** — 11th CLI subcommand (was 10).

### Changed

- RS decode Chien search and Forney algorithm updated to use `alpha^pos` convention
  (matching the evaluation-based code's DFT syndromes). Single-error correction remains
  the reliable path; multi-error BM needs syndrome convention fix (2 tests `#[ignore]`d).

### Fixed

- BM multi-error debug output removed; tests properly `#[ignore]`d with explanation.

## [0.3.0] — 2026-07-23

### Added

- **Berlekamp-Massey RS decoder infrastructure** — `error_correction.rs` now includes
  proper syndrome computation, Berlekamp-Massey algorithm, Chien search, and Forney
  algorithm functions. Single-error correction works via brute-force (reliable for
  small steganographic payloads); multi-error correction via BM is implemented but
  needs convention fixes for the non-systematic evaluation code (2 tests `#[ignore]`d).
- **Live pipeline `--signing-key` option** — `steganographer video --signing-key <path>`
  and `steganographer audio --signing-key <path>` now accept a persistent Ed25519 signing
  key file instead of generating an ephemeral keypair per run. Enables reproducible
  verification across sessions.
- **Fuzz CI job** — Nightly fuzz job in CI (`.github/workflows/ci.yml`) running all 3
  fuzz targets for 60s each with `cargo +nightly fuzz`.
- **GF(2^8) polynomial helpers** — `gf_poly_eval`, `gf_poly_mul`, `gf_div` functions
  added to `error_correction.rs` for the BM/Chien/Forney pipeline.
- **4 new error correction tests** — `test_two_error_correction`, `test_two_errors_with_higher_parity`
  (ignored — BM convention fix needed), `test_gf_poly_eval`, `test_gf_poly_mul`.
- **C2PA interoperability decision** — Recorded in `docs/architecture.md`: deferred,
  monitor but do not implement. Rationale: C2PA operates on files, not live streams.
  Revisit when C2PA adds a streaming profile.
- **Dashboard DOCS array** — `key-rotation.md` added to the embedded docs list so the
  in-dashboard documentation viewer can serve it.

### Changed

- RS decode now uses syndrome-based error detection (polynomial-time) before falling
  back to brute-force correction, rather than pure brute-force.
- Test badge updated to 286 (was 282).
- Doc file count updated to 18 in all references (was 17 — `key-rotation.md` added
  in v0.2.0 but missed in some count references).

### Fixed

- **Stale doc counts** — All test counts, module counts, and subcommand counts
  corrected across every file (zero stale references remaining per comprehensive grep).

## [0.2.0] — 2026-07-22

### Security (Critical)

- **.gitignore hardened** — Added `keys/`, `output/`, `*.key`, `*.pub` to `.gitignore`, mirroring the existing `.dockerignore` exclusions that were missing from `.gitignore`.
- **Secret-scanning CI gate** — Added `gitleaks` to CI (`.github/workflows/ci.yml`) with custom `.gitleaks.toml` config. Any future key/credential leak fails CI.
- **Dashboard authentication** — Default bind changed from `0.0.0.0` to `127.0.0.1`. Added `--host` flag for explicit `0.0.0.0` opt-in. Added `--auth-token` flag with Bearer token auth on POST routes (`/api/config`, `/api/metrics/reset`) using constant-time comparison via `subtle` crate. Replaced `CorsLayer::permissive()` with restrictive CORS.
- **Cargo.lock committed** — For reproducible builds and dependency auditability (was gitignored).
- **Dockerfile non-root** — Container now runs as `stego` user instead of root. Dashboard CMD uses `--host 127.0.0.1`.

### Security (Major crypto fixes)

- **AEAD nonce reuse fixed** — `encryption.rs` now prepends a 4-byte random salt to the ChaCha20-Poly1305 nonce derivation. Each invocation gets a unique nonce even with identical `frame_index` (prevents key+nonce reuse in batch encodes). Ciphertext format: `salt(4) || ciphertext || tag`.
- **CLI spread-spectrum key wiring fixed** — `embed_ss_bit` now uses the secret key from `SpreadSpectrumVideo` to seed the PN-sequence RNG (was ignored, breaking round-trip verification and confidentiality).
- **RS decode DoS bound** — `error_correction::decode()` now caps `parity_count` (≤16) and `data_len` (≤65536) symmetric with `encode()`, preventing CPU-exhaustion via crafted media.
- **`unreachable!()` removed** — `gf_inv` now returns 0 with an error log instead of panicking (defense-in-depth).
- **`dct_video` CLI stub fixed** — Now returns a clear error instead of silently falling back to LSB embedding (core library `DctVideo` is correct; CLI raw-byte path was a stub).
- **Config bits validation** — Added `LsbVideo::try_new()` / `LsbAudio::try_new()` returning `Result`. CLI callers now validate bits from config/CLI args instead of panicking.
- **lsb_audio verify** — Now `bail!`s on missing `--embedding-key` instead of silently using a zero key.
- **KDF context dedup** — `cmd_encode.rs` now calls `kdf::derive_all()` instead of hand-copying context strings.

### Added

- **CLI integration tests** — 10 integration tests in `steganographer-cli/tests/cli_integration_tests.rs` covering keygen, lsb_video/audio round-trips, encryption, ECC, spread-spectrum, dct_video error, config check, unsigned media verify, and info capacity. First test coverage for the CLI crate.
- **`--master-secret-file` / `--master-secret-stdin`** — Safer alternatives to `--master-secret` for the `derive` command (secrets no longer visible in shell history / `ps`).
- **Entropy warning** — `derive` command warns if master secret is < 32 bytes (BLAKE3 derive_key is not a slow KDF).
- **Public key visibility** — Live video/audio pipelines now print the signing public key via `eprintln!` (unconditional stderr) so `--quiet` doesn't hide it.
- **Fuzz harness** — Proper `cargo-fuzz` targets with `Cargo.toml` and `fuzz_target!` macros: `fuzz_lsb_video_extract`, `fuzz_payload_from_bytes`, `fuzz_rs_decode` (regression test for the DoS finding).
- **`rust-toolchain.toml`** — Pins stable Rust + clippy + rustfmt for deterministic builds.
- **`SpreadSpectrumVideo::key()`** — Public accessor for the secret key (used by CLI embed/verify).
- **`LsbVideo::try_new()` / `LsbAudio::try_new()`** — Fallible constructors for untrusted input.
- **Nonce-reuse regression test** — `test_same_frame_index_different_salt` verifies the fix.
- **Key rotation documentation** — Guidance on rotation and revocation in `docs/key-rotation.md`.
- **CLI reference for `analyze` and `derive`** — Full documentation in `docs/cli-reference.md` including Mermaid diagram, options, examples, and security notes.

### Changed

- **CLI subcommands** — 10 (was 6): added `info`, `analyze`, `derive`, `config`.
- **Core modules** — 21 (was 16): added `adaptive`, `hash_chain`, `kdf`, `mdct_audio`, `steganalysis`.
- **Test count** — 282 (was 132 at v0.1.0): 171 core unit + 76 core integration + 10 CLI integration + 23 dashboard + 1 GStreamer + 1 doc-test.
- **`deny.toml`** — Advisory policy now matches its comment: `deny = ["medium", "high", "critical"]`.
- **`docs/threat-model.md`** — T2 "Residual Risk: None" replaced with scoped statement acknowledging T4 (signature stripping).
- **`docs/platforms.md`** — Windows section relabeled "Community-Supported — No CI Coverage".
- **`docs/roadmap.md`** — Real Gantt dates (2026-2027), correct test count, correct subcommand count.
- **Dockerfile example** — `docs/platforms.md` Docker example synced with real Dockerfile (rust:1.97, pkg-config, /build workdir).

### Fixed

- **`--quiet` hiding public key** — Live pipelines now print the public key to stderr unconditionally.
- **`deny.toml` policy mismatch** — Advisory severity policy now enforces what the comment claims.
- **Threat model contradiction** — T2/T4 residual risk statements reconciled.
- **Fuzz harness** — Was not a runnable cargo-fuzz target; now properly structured with `Cargo.toml` and `fuzz_target!` macros.
- **Stale documentation** — All test counts, module counts, and subcommand counts updated across README.md, AGENTS.md, per-crate AGENTS.md files, roadmap.md, and cli-reference.md.

## [0.1.0] — 2026-03-06

### Added

- **LSB Video Steganography** — sequential embedding with 1–4 bits, length prefix, round-trip extraction
- **LSB Audio Steganography** — keyed PRNG permutation (ChaCha8), 1–4 bits, length prefix extraction
- **Text Overlay** — built-in 8×8 bitmap font, configurable position/color/scale
- **Info Bar** — QR code, Code-128 barcode, and metadata overlay that survives compression
- **BLAKE3 + Ed25519 Signing** — per-frame hashing and signing with 104-byte payload
- **Pluggable Signing Backends** — Ed25519 and Ethereum/secp256k1 via `SignerBackend` trait
- **GStreamer Integration** — real-time processing via AppSink/AppSrc (V4L2, AVFoundation, PulseAudio, PipeWire)
- **CLI** — 6 subcommands: `video`, `audio`, `encode`, `verify`, `keygen`, `dashboard`
- **Configuration** — full TOML config with modular pipeline chains
- **Web Dashboard** — three-tab GUI (Video | Audio | Docs) with real-time encode/decode verification
- **Audio Dashboard** — microphone capture with waveform/spectrum visualization, WAV recording
- **Documentation Viewer** — browse all project docs in-dashboard with syntax highlighting
- **MetaMask / Ethereum** — browser-based `personal_sign` via EIP-1193
- **Dynamic LSB Configuration** — live config changes via `POST /api/config`
- **QR Data Matrix Overlay** — 13×13 binary grid encoding metadata with timestamp
- **Keyboard Shortcuts** — Space=camera, R=record, 1/2/3=tabs, +/−=LSB, E=export
- **Session Export** — download session report as JSON
- **Copy-to-Clipboard** — buttons on hash and signature fields
- **Help Tooltips** — custom JavaScript tooltips
- **Session Stats API** — `GET /api/session` endpoint
- **Auto-Start Camera** — `?autostart=1` URL parameter
- **Footer Verified Counter** — live ✅ X / ❌ Y ratio
- **132 Tests** — 56 core unit + 58 core integration + 12 dashboard + 1 GStreamer + 5 Ethereum (feature-gated)
- **17 Documentation Files** — architecture, cryptography, algorithms, CLI, config, GStreamer, platforms, API, security, threat model, theory, contributing, roadmap, FAQ

[Unreleased]: https://github.com/docxology/steganographer/compare/v0.9.1...HEAD
[0.4.0]: https://github.com/docxology/steganographer/releases/tag/v0.4.0
[0.3.0]: https://github.com/docxology/steganographer/releases/tag/v0.3.0
[0.2.0]: https://github.com/docxology/steganographer/releases/tag/v0.2.0
[0.1.0]: https://github.com/docxology/steganographer/releases/tag/v0.1.0
