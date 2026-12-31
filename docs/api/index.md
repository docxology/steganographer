# API index — steganographer

Rust workspace layout (version 0.9.1, MSRV 1.91):

| Crate | Source | Public surface |
| --- | --- | --- |
| `steganographer-core` | `steganographer-core/src/` | Config, packet framing, carrier contracts, hashing/signing (`crypto`), encryption, signer backends, metrics, video/audio traits, LSB video/audio, spread spectrum, DCT, error correction, multi-frame, overlay, hash chain, adaptive, info bar, forensics, KDF, revocation, OTS features, learned feature module, [WASM inspector](../../steganographer-core/src/wasm_inspector.rs) |
| `steganographer-cli` | `steganographer-cli/src/` | `steganographer` binary: encode, verify, keygen, scan, video/audio live pipelines, packet, OTS, dashboard, envelope, and key-policy commands (`cli.rs`, `main.rs`, `cmd_*.rs`) |
| `steganographer-gst` | `steganographer-gst/src/` | GStreamer elements and plugin registration (`video_filter.rs`, `audio_filter.rs`, `elements.rs`, `plugin.rs`) |
| `steganographer-dashboard` | `steganographer-dashboard/src/` | Axum/WebSocket dashboard backend (`lib.rs`, `ws_handler.rs`, `webrtc.rs`) and static assets |
| `steganographer-wasm` | `steganographer-wasm/src/` | Browser/WASM bindings (`api.rs`, `bindings.rs`, `lib.rs`). [The API](../../steganographer-wasm/src/api.rs) calls the core inspector. |

## Core modules

[Public modules](../../steganographer-core/src/lib.rs) across all feature sets include
`crypto`, `encryption`, `kdf`, `carrier`, `carrier_binding`,
`packet`, `lsb_video`, `lsb_audio`, `spread_spectrum`, `dct_video`,
`mdct_audio`, `error_correction`, `multi_frame`, `overlay`, `info_bar`,
`hash_chain`, `adaptive`, `placement`, `password`, `revocation`, `config`,
`metrics`, `signer_backend`, `steganalysis`, `forensics`, `transforms`,
`unicode_text`, `video`, `audio`, `wasm_inspector`, `ots_config`, `ots_client`,
`ots_handler`, and `learned`.

## Core features

The [core manifest](../../steganographer-core/Cargo.toml) defines these feature keys.

| Feature | Effect |
| --- | --- |
| `default` | Enables `ots`. |
| `ots` | Enables the OpenTimestamps client and handler. |
| `ethereum` | Enables the Ethereum backend and verifier. |
| `learned` | Enables the learned module. |
| `learned-eval` | Enables `learned` and the OpenH264 evaluation dependency. |

GStreamer and browser bindings live in separate workspace crates,
[`steganographer-gst`](../../steganographer-gst/Cargo.toml) and
[`steganographer-wasm`](../../steganographer-wasm/Cargo.toml).

Rustdoc is the authoritative signature reference (`cargo doc --workspace
--all-features --no-deps --locked`). The CLI is documented in
[../cli-reference.md](../cli-reference.md).
