# API index — steganographer

Rust workspace layout (version 0.9.1, MSRV 1.91):

| Crate | Source | Public surface |
| --- | --- | --- |
| `steganographer-core` | `steganographer-core/src/` | Config, packet framing, carrier contracts, hashing/signing (`crypto`), encryption, signer backends, metrics, video/audio traits, LSB video/audio, spread spectrum, DCT, error correction, multi-frame, overlay, hash chain, adaptive, info bar, forensics, KDF, revocation, OTS features, learned feature module |
| `steganographer-cli` | `steganographer-cli/src/` | `steganographer` binary: encode, verify, keygen, scan, video/audio live pipelines, packet, OTS, dashboard, envelope, and key-policy commands (`cli.rs`, `main.rs`, `cmd_*.rs`) |
| `steganographer-gst` | `steganographer-gst/src/` | GStreamer elements and plugin registration (`video_filter.rs`, `audio_filter.rs`, `elements.rs`, `plugin.rs`) |
| `steganographer-dashboard` | `steganographer-dashboard/src/` | Axum/WebSocket dashboard backend (`lib.rs`, `ws_handler.rs`, `webrtc.rs`) and static assets |
| `steganographer-wasm` | `steganographer-wasm/src/` | Browser/WASM bindings (`api.rs`, `bindings.rs`, `lib.rs`, `wasm_inspector.rs`) |

Core module map: `crypto`, `encryption`, `kdf`, `carrier`, `carrier_binding`,
`packet`, `lsb_video`, `lsb_audio`, `spread_spectrum`, `dct_video`,
`mdct_audio`, `error_correction`, `multi_frame`, `overlay`, `info_bar`,
`hash_chain`, `adaptive`, `placement`, `password`, `revocation`, `config`,
`metrics`, `signer_backend`, `steganalysis`, `forensics`, `transforms`,
`unicode_text`, `video`, `audio`, `carrier`. Optional features: `gst`, `ots`,
`learned`, `wasm`.

Rustdoc is the authoritative signature reference (`cargo doc --workspace
--all-features --no-deps --locked`); the CLI is documented in
[../cli-reference.md](../cli-reference.md).
