[![Crates.io](https://img.shields.io/crates/v/ktls)](https://crates.io/crates/ktls)
[![Docs.rs](https://docs.rs/ktls/badge.svg)](https://docs.rs/ktls)
[![Test pipeline](https://github.com/rustls/ktls/actions/workflows/test.yml/badge.svg)](https://github.com/rustls/ktls/actions/workflows/test.yml?query=branch%3Amain)
[![Coverage Status (codecov.io)](https://codecov.io/gh/rustls/ktls/branch/main/graph/badge.svg)](https://codecov.io/gh/rustls/ktls/)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

# ktls - Kernel TLS offload (kTLS) support built on top of [rustls].

This crate provides high-level APIs for configuring [kernel TLS offload] (kTLS).

## TLS 1.3 key updates

Use `KtlsStream::from_unbuffered_client` or `KtlsStream::from_unbuffered_server`
with a completed rustls unbuffered connection to retain `KernelConnection` state.
Enable secret extraction in the rustls config, drive the handshake to
`ConnectionState::WriteTraffic`, and transmit all handshake output before handing
its socket and connection to kTLS. Process all received TLS input before handoff.

These streams install updated receive keys and reply to peer update requests
before sending further application data. The kernel must support rekeying
(Linux 6.14 or newer); an installation or response error makes the stream unusable.
The existing buffered `config_ktls_*` conversions and `KtlsStream::new` do not retain
key-management state and report `Unsupported` when a peer sends a KeyUpdate.

As with rustls's `KernelConnection`, callers are responsible for limiting traffic
before the negotiated cipher's confidentiality limit is reached. This API handles
peer updates but does not initiate updates automatically.

## License

This project is primarily distributed under the terms of both the MIT license
and the Apache License (Version 2.0).

See [LICENSE-APACHE](LICENSE-APACHE) and [LICENSE-MIT](LICENSE-MIT) for details.

[kernel TLS offload]: https://www.kernel.org/doc/html/latest/networking/tls-offload.html
[rustls]: https://docs.rs/rustls/latest/rustls/kernel/index.html
