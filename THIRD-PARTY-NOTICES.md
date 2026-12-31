# Third-Party Notices

The main runtime and the optional `nai-pack` and `nai-unpack` tools use [GPL-3.0-or-later](LICENSE). The standalone `nai-git-delta` crate is available under your choice of [Apache-2.0](crates/nai-git-delta/LICENSE-APACHE) or [MIT](crates/nai-git-delta/LICENSE-MIT). The [PureDarwin XNU patch](patches/puredarwin/README.md) has its own [APSL-2.0](patches/puredarwin/APSL-2.0.txt) terms.

The Rust table covers all external packages in `Cargo.lock`, including test and target-specific dependencies. The three crates from [AgentENV](https://github.com/nai-virt/AgentENV/blob/ffdaf5fca55783efd1432eb6f013b8d1dab31b2c/LICENSE) use the repository license. The Go table covers the modules linked into the services and lists separately licensed packages. Binary releases must include the applicable license texts and copyright notices.

Apple SDKs, KDKs, IPSWs, and other Apple components are not distributed by this repository.

## Rust / Cargo dependencies

| Crate | Version | License |
|---|---|---|
| `adler2` | 2.0.1 | 0BSD OR MIT OR Apache-2.0 |
| `adler32furious` | 0.1.2 | MIT OR Apache-2.0 |
| `aho-corasick` | 1.1.5 | Unlicense OR MIT |
| `allocator-api2` | 0.2.22 | MIT OR Apache-2.0 |
| `android_system_properties` | 0.1.7 | MIT OR Apache-2.0 |
| `anstream` | 1.0.1 | MIT OR Apache-2.0 |
| `anstyle` | 1.0.15 | MIT OR Apache-2.0 |
| `anstyle-parse` | 1.0.1 | MIT OR Apache-2.0 |
| `anstyle-query` | 1.1.6 | MIT OR Apache-2.0 |
| `anstyle-wincon` | 3.0.12 | MIT OR Apache-2.0 |
| `anyhow` | 1.0.105 | MIT OR Apache-2.0 |
| `array-const-fn-init` | 0.1.1 | MIT/Apache-2.0 |
| `arrayvec` | 0.7.8 | MIT OR Apache-2.0 |
| `async-trait` | 0.1.92 | MIT OR Apache-2.0 |
| `asyncband` | 0.7.4 | Apache-2.0 |
| `asyncband` | 0.8.1 | Apache-2.0 |
| `atomic-waker` | 1.1.2 | Apache-2.0 OR MIT |
| `autocfg` | 1.5.2 | Apache-2.0 OR MIT |
| `aws-lc-rs` | 1.20.0 | ISC AND (Apache-2.0 OR ISC) |
| `aws-lc-sys` | 0.48.0 | ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0) |
| `axum` | 0.8.9 | MIT |
| `axum-core` | 0.5.6 | MIT |
| `backon` | 1.7.1 | Apache-2.0 |
| `base64` | 0.22.1 | MIT OR Apache-2.0 |
| `base64` | 0.23.1 | MIT OR Apache-2.0 |
| `bincode` | 1.3.3 | MIT |
| `bitflags` | 1.3.2 | MIT/Apache-2.0 |
| `bitflags` | 2.13.2 | MIT OR Apache-2.0 |
| `block-buffer` | 0.10.4 | MIT OR Apache-2.0 |
| `block-buffer` | 0.12.3 | MIT OR Apache-2.0 |
| `bstr` | 1.14.0 | MIT OR Apache-2.0 |
| `bumpalo` | 3.20.4 | MIT OR Apache-2.0 |
| `bytecount` | 0.6.9 | Apache-2.0/MIT |
| `bytemuck` | 1.25.2 | Zlib OR Apache-2.0 OR MIT |
| `byteorder` | 1.5.1 | Unlicense OR MIT |
| `bytes` | 1.12.2 | MIT |
| `bytesize` | 1.3.3 | Apache-2.0 |
| `bzip2` | 0.6.1 | MIT OR Apache-2.0 |
| `cc` | 1.14.0 | MIT OR Apache-2.0 |
| `cfg-if` | 1.0.5 | MIT OR Apache-2.0 |
| `cfg_aliases` | 0.2.2 | MIT |
| `chacha20` | 0.10.2 | MIT OR Apache-2.0 |
| `chrono` | 0.4.46 | MIT OR Apache-2.0 |
| `clap` | 4.6.10 | MIT OR Apache-2.0 |
| `clap_builder` | 4.6.10 | MIT OR Apache-2.0 |
| `clap_complete` | 4.6.12 | MIT OR Apache-2.0 |
| `clap_derive` | 4.6.9 | MIT OR Apache-2.0 |
| `clap_lex` | 1.1.2 | MIT OR Apache-2.0 |
| `cmake` | 0.1.58 | MIT OR Apache-2.0 |
| `cmov` | 0.5.4 | Apache-2.0 OR MIT |
| `colorchoice` | 1.0.6 | MIT OR Apache-2.0 |
| `console` | 0.15.11 | MIT |
| `const-hex` | 1.20.0 | MIT OR Apache-2.0 |
| `const-oid` | 0.10.3 | Apache-2.0 OR MIT |
| `const-random` | 0.1.20 | MIT OR Apache-2.0 |
| `const-random-macro` | 0.1.18 | MIT OR Apache-2.0 |
| `const_format` | 0.2.37 | Zlib |
| `const_format_proc_macros` | 0.2.37 | Zlib |
| `core-foundation` | 0.10.1 | MIT OR Apache-2.0 |
| `core-foundation-sys` | 0.8.7 | MIT OR Apache-2.0 |
| `core_detect` | 1.0.0 | MIT/Apache-2.0 |
| `cpufeatures` | 0.2.17 | MIT OR Apache-2.0 |
| `cpufeatures` | 0.3.2 | MIT OR Apache-2.0 |
| `crc` | 3.4.0 | MIT OR Apache-2.0 |
| `crc-catalog` | 2.5.0 | MIT OR Apache-2.0 |
| `crc-fast` | 1.10.0 | MIT OR Apache-2.0 |
| `crc32c` | 0.6.9 | MIT OR Apache-2.0 |
| `crc32fast` | 1.5.6 | MIT OR Apache-2.0 |
| `critical-section` | 1.2.0 | MIT OR Apache-2.0 |
| `crossbeam-channel` | 0.5.17 | MIT OR Apache-2.0 |
| `crossbeam-deque` | 0.8.8 | MIT OR Apache-2.0 |
| `crossbeam-epoch` | 0.9.21 | MIT OR Apache-2.0 |
| `crossbeam-utils` | 0.8.23 | MIT OR Apache-2.0 |
| `crossterm` | 0.28.1 | MIT |
| `crossterm_winapi` | 0.9.1 | MIT |
| `crunchy` | 0.2.4 | MIT |
| `crypto-common` | 0.1.7 | MIT OR Apache-2.0 |
| `crypto-common` | 0.2.2 | MIT OR Apache-2.0 |
| `ctor` | 1.0.15 | Apache-2.0 OR MIT |
| `ctutils` | 0.4.9 | Apache-2.0 OR MIT |
| `darling` | 0.20.11 | MIT |
| `darling_core` | 0.20.11 | MIT |
| `darling_macro` | 0.20.11 | MIT |
| `dashmap` | 6.2.1 | MIT |
| `data-encoding` | 2.11.1 | MIT |
| `defmt` | 1.2.0 | MIT OR Apache-2.0 |
| `defmt-macros` | 1.2.0 | MIT OR Apache-2.0 |
| `defmt-parser` | 1.1.0 | MIT OR Apache-2.0 |
| `deranged` | 0.5.9 | MIT OR Apache-2.0 |
| `derive_builder` | 0.20.2 | MIT OR Apache-2.0 |
| `derive_builder_core` | 0.20.2 | MIT OR Apache-2.0 |
| `derive_builder_macro` | 0.20.2 | MIT OR Apache-2.0 |
| `digest` | 0.10.7 | MIT OR Apache-2.0 |
| `digest` | 0.11.3 | MIT OR Apache-2.0 |
| `displaydoc` | 0.2.7 | MIT OR Apache-2.0 |
| `dlv-list` | 0.5.2 | MIT OR Apache-2.0 |
| `dunce` | 1.0.5 | CC0-1.0 OR MIT-0 OR Apache-2.0 |
| `either` | 1.19.0 | MIT OR Apache-2.0 |
| `encode_unicode` | 1.0.0 | Apache-2.0 OR MIT |
| `equivalent` | 1.0.3 | Apache-2.0 OR MIT |
| `errno` | 0.3.15 | MIT OR Apache-2.0 |
| `eventsource-stream` | 0.2.3 | MIT OR Apache-2.0 |
| `fastrand` | 2.5.0 | Apache-2.0 OR MIT |
| `filetime` | 0.2.30 | MIT/Apache-2.0 |
| `find-msvc-tools` | 0.1.18 | MIT OR Apache-2.0 |
| `flate2` | 1.2.0 | MIT OR Apache-2.0 |
| `fnv` | 1.0.7 | Apache-2.0 / MIT |
| `foldhash` | 0.2.0 | Zlib |
| `form_urlencoded` | 1.2.3 | MIT OR Apache-2.0 |
| `futures` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-channel` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-core` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-executor` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-io` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-macro` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-sink` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-task` | 0.3.34 | MIT OR Apache-2.0 |
| `futures-timer` | 3.0.4 | MIT/Apache-2.0 |
| `futures-util` | 0.3.34 | MIT OR Apache-2.0 |
| `generic-array` | 0.14.7 | MIT |
| `getrandom` | 0.2.17 | MIT OR Apache-2.0 |
| `getrandom` | 0.3.4 | MIT OR Apache-2.0 |
| `getrandom` | 0.4.4 | MIT OR Apache-2.0 |
| `getset` | 0.1.8 | MIT |
| `globset` | 0.4.22 | Unlicense OR MIT |
| `gloo-timers` | 0.4.1 | MIT OR Apache-2.0 |
| `gptman` | 1.1.4 | MIT OR Apache-2.0 |
| `hash32` | 0.3.1 | MIT OR Apache-2.0 |
| `hashbrown` | 0.14.5 | MIT OR Apache-2.0 |
| `hashbrown` | 0.16.1 | MIT OR Apache-2.0 |
| `hashbrown` | 0.17.2 | MIT OR Apache-2.0 |
| `heapless` | 0.9.4 | MIT OR Apache-2.0 |
| `heck` | 0.4.1 | MIT OR Apache-2.0 |
| `heck` | 0.5.0 | MIT OR Apache-2.0 |
| `hex` | 0.4.3 | MIT OR Apache-2.0 |
| `hickory-net` | 0.26.4 | MIT OR Apache-2.0 |
| `hickory-proto` | 0.26.4 | MIT OR Apache-2.0 |
| `hickory-resolver` | 0.26.4 | MIT OR Apache-2.0 |
| `hmac` | 0.12.1 | MIT OR Apache-2.0 |
| `hmac` | 0.13.0 | MIT OR Apache-2.0 |
| `http` | 1.6.0 | MIT OR Apache-2.0 |
| `http-auth` | 0.1.10 | MIT/Apache-2.0 |
| `http-body` | 1.1.0 | MIT |
| `http-body-util` | 0.1.5 | MIT |
| `httparse` | 1.10.1 | MIT OR Apache-2.0 |
| `httpdate` | 1.0.4 | MIT OR Apache-2.0 |
| `hybrid-array` | 0.4.16 | MIT OR Apache-2.0 |
| `hyper` | 1.13.1 | MIT |
| `hyper-rustls` | 0.27.11 | Apache-2.0 OR ISC OR MIT |
| `hyper-util` | 0.1.22 | MIT |
| `iana-time-zone` | 0.1.65 | MIT OR Apache-2.0 |
| `iana-time-zone-haiku` | 0.1.2 | MIT OR Apache-2.0 |
| `icu_collections` | 2.4.0 | Unicode-3.0 |
| `icu_locale_core` | 2.4.0 | Unicode-3.0 |
| `icu_normalizer` | 2.4.0 | Unicode-3.0 |
| `icu_normalizer_data` | 2.4.0 | Unicode-3.0 |
| `icu_properties` | 2.4.0 | Unicode-3.0 |
| `icu_properties_data` | 2.4.0 | Unicode-3.0 |
| `icu_provider` | 2.4.0 | Unicode-3.0 |
| `ident_case` | 1.0.1 | MIT/Apache-2.0 |
| `idna` | 1.1.0 | MIT OR Apache-2.0 |
| `idna_adapter` | 1.2.2 | Apache-2.0 OR MIT |
| `indexmap` | 2.14.2 | Apache-2.0 OR MIT |
| `indicatif` | 0.17.11 | MIT |
| `ipconfig` | 0.3.5 | MIT OR Apache-2.0 |
| `ipnet` | 2.12.3 | MIT OR Apache-2.0 |
| `ipnetwork` | 0.21.1 | MIT OR Apache-2.0 |
| `is_terminal_polyfill` | 1.70.2 | MIT OR Apache-2.0 |
| `itoa` | 1.0.19 | MIT OR Apache-2.0 |
| `jiff` | 0.2.46 | Unlicense OR MIT |
| `jiff` | 1.1.1 | Unlicense OR MIT |
| `jiff-core` | 0.1.8 | Unlicense OR MIT |
| `jiff-core` | 1.1.1 | Unlicense OR MIT |
| `jiff-static` | 0.2.46 | Unlicense OR MIT |
| `jiff-static` | 1.1.1 | Unlicense OR MIT |
| `jiff-tzdb` | 0.1.10 | Unlicense OR MIT |
| `jiff-tzdb` | 1.0.0 | Unlicense OR MIT |
| `jiff-tzdb-platform` | 0.1.3 | Unlicense OR MIT |
| `jiff-tzdb-platform` | 1.0.0 | Unlicense OR MIT |
| `jni` | 0.22.5 | MIT OR Apache-2.0 |
| `jni-macros` | 0.22.5 | MIT OR Apache-2.0 |
| `jni-sys` | 0.4.1 | MIT OR Apache-2.0 |
| `jni-sys-macros` | 0.4.1 | MIT OR Apache-2.0 |
| `jobserver` | 0.1.35 | MIT OR Apache-2.0 |
| `js-sys` | 0.3.107 | MIT OR Apache-2.0 |
| `konst` | 0.2.20 | Zlib |
| `konst_macro_rules` | 0.2.19 | Zlib |
| `lazy_static` | 1.5.1 | MIT OR Apache-2.0 |
| `libbz2-rs-sys` | 0.2.8 | bzip2-1.0.6 |
| `libc` | 0.2.192 | MIT OR Apache-2.0 |
| `link-section` | 0.19.5 | Apache-2.0 OR MIT |
| `linktime-proc-macro` | 0.2.3 | Apache-2.0 OR MIT |
| `linux-raw-sys` | 0.12.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `linux-raw-sys` | 0.4.15 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `litemap` | 0.8.3 | Unicode-3.0 |
| `lock_api` | 0.4.14 | MIT OR Apache-2.0 |
| `log` | 0.4.35 | MIT OR Apache-2.0 |
| `lru` | 0.16.4 | MIT |
| `lru-slab` | 0.1.3 | MIT OR Apache-2.0 OR Zlib |
| `lz4-sys` | 1.11.1+lz4-1.10.0 | MIT |
| `lzma-rust2` | 0.27.0 | Apache-2.0 |
| `managed` | 0.8.0 | 0BSD |
| `matchers` | 0.2.0 | MIT |
| `matchit` | 0.8.4 | MIT AND BSD-3-Clause |
| `md-5` | 0.11.0 | MIT OR Apache-2.0 |
| `memchr` | 2.8.4 | Unlicense OR MIT |
| `memmap2` | 0.9.12 | MIT OR Apache-2.0 |
| `metrics` | 0.24.6 | MIT |
| `mime` | 0.3.18 | MIT OR Apache-2.0 |
| `minimal-lexical` | 0.2.1 | MIT/Apache-2.0 |
| `miniz_oxide` | 0.9.1 | MIT OR Zlib OR Apache-2.0 |
| `mio` | 1.2.6 | MIT |
| `moka` | 0.12.16 | (MIT OR Apache-2.0) AND Apache-2.0 |
| `ndk-context` | 0.1.1 | MIT OR Apache-2.0 |
| `nix` | 0.27.1 | MIT |
| `nix` | 0.30.1 | MIT |
| `nom` | 7.1.3 | MIT |
| `nom-derive` | 0.10.1 | MIT/Apache-2.0 |
| `nom-derive-impl` | 0.10.1 | MIT/Apache-2.0 |
| `ntapi` | 0.4.3 | Apache-2.0 OR MIT |
| `nu-ansi-term` | 0.50.3 | MIT |
| `num-conv` | 0.2.2 | MIT OR Apache-2.0 |
| `num-traits` | 0.2.19 | MIT OR Apache-2.0 |
| `num_enum` | 0.7.6 | BSD-3-Clause OR MIT OR Apache-2.0 |
| `num_enum_derive` | 0.7.6 | BSD-3-Clause OR MIT OR Apache-2.0 |
| `number_prefix` | 0.4.0 | MIT |
| `object` | 0.41.1 | Apache-2.0 OR MIT |
| `object-store-operator` | 0.1.0 | MIT (AgentENV repository LICENSE) |
| `oci-client` | 0.20.0 | Apache-2.0 |
| `oci-spec` | 0.10.0 | Apache-2.0 |
| `olpc-cjson` | 0.1.4 | MIT OR Apache-2.0 |
| `once_cell` | 1.21.4 | MIT OR Apache-2.0 |
| `once_cell_polyfill` | 1.70.2 | MIT OR Apache-2.0 |
| `opendal` | 0.59.5 | Apache-2.0 |
| `opendal-core` | 0.59.5 | Apache-2.0 |
| `opendal-http-transport-reqwest` | 0.59.5 | Apache-2.0 |
| `opendal-layer-concurrent-limit` | 0.59.5 | Apache-2.0 |
| `opendal-layer-logging` | 0.59.5 | Apache-2.0 |
| `opendal-layer-retry` | 0.59.5 | Apache-2.0 |
| `opendal-layer-timeout` | 0.59.5 | Apache-2.0 |
| `opendal-service-s3` | 0.59.5 | Apache-2.0 |
| `openssl-probe` | 0.2.2 | MIT OR Apache-2.0 |
| `ordered-multimap` | 0.7.3 | MIT |
| `overlaybd` | 0.1.0 | MIT (AgentENV repository LICENSE) |
| `papergrid` | 0.12.0 | MIT |
| `parking_lot` | 0.12.5 | MIT OR Apache-2.0 |
| `parking_lot_core` | 0.9.12 | MIT OR Apache-2.0 |
| `parse-dockerfile` | 0.1.9 | Apache-2.0 OR MIT |
| `percent-encoding` | 2.3.2 | MIT OR Apache-2.0 |
| `phf` | 0.11.3 | MIT |
| `phf_codegen` | 0.11.3 | MIT |
| `phf_generator` | 0.11.3 | MIT |
| `phf_shared` | 0.11.3 | MIT |
| `pin-project-lite` | 0.2.19 | Apache-2.0 OR MIT |
| `pkg-config` | 0.3.34 | MIT OR Apache-2.0 |
| `plist` | 1.11.0 | MIT |
| `portable-atomic` | 1.15.0 | Apache-2.0 OR MIT |
| `portable-atomic-util` | 0.2.8 | Apache-2.0 OR MIT |
| `potential_utf` | 0.1.6 | Unicode-3.0 |
| `powerfmt` | 0.2.1 | MIT OR Apache-2.0 |
| `ppv-lite86` | 0.2.21 | MIT OR Apache-2.0 |
| `prefix-trie` | 0.10.2 | MIT OR Apache-2.0 |
| `proc-macro-crate` | 3.5.0 | MIT OR Apache-2.0 |
| `proc-macro-error` | 1.0.4 | MIT OR Apache-2.0 |
| `proc-macro-error-attr` | 1.0.4 | MIT OR Apache-2.0 |
| `proc-macro2` | 1.0.107 | MIT OR Apache-2.0 |
| `proptest` | 1.12.0 | MIT OR Apache-2.0 |
| `quick-xml` | 0.42.0 | MIT |
| `quinn` | 0.11.12 | MIT OR Apache-2.0 |
| `quinn-proto` | 0.11.19 | MIT OR Apache-2.0 |
| `quinn-udp` | 0.5.16 | MIT OR Apache-2.0 |
| `quote` | 1.0.47 | MIT OR Apache-2.0 |
| `r-efi` | 5.3.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later |
| `r-efi` | 7.2.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later |
| `rand` | 0.10.5 | MIT OR Apache-2.0 |
| `rand` | 0.8.8 | MIT OR Apache-2.0 |
| `rand` | 0.9.5 | MIT OR Apache-2.0 |
| `rand_chacha` | 0.3.1 | MIT OR Apache-2.0 |
| `rand_chacha` | 0.9.0 | MIT OR Apache-2.0 |
| `rand_core` | 0.10.1 | MIT OR Apache-2.0 |
| `rand_core` | 0.6.4 | MIT OR Apache-2.0 |
| `rand_core` | 0.9.5 | MIT OR Apache-2.0 |
| `rand_pcg` | 0.10.3 | MIT OR Apache-2.0 |
| `rand_xorshift` | 0.5.0 | MIT OR Apache-2.0 |
| `rapidhash` | 4.5.1 | MIT OR Apache-2.0 |
| `rayon` | 1.12.0 | MIT OR Apache-2.0 |
| `rayon-core` | 1.13.0 | MIT OR Apache-2.0 |
| `redox_syscall` | 0.5.18 | MIT |
| `regex` | 1.13.2 | MIT OR Apache-2.0 |
| `regex-automata` | 0.4.19 | MIT OR Apache-2.0 |
| `regex-syntax` | 0.8.12 | MIT OR Apache-2.0 |
| `reqsign-aws-core` | 3.4.0 | Apache-2.0 |
| `reqsign-aws-v4` | 3.5.0 | Apache-2.0 |
| `reqsign-core` | 3.3.4 | Apache-2.0 |
| `reqsign-file-read-tokio` | 3.0.9 | Apache-2.0 |
| `reqwest` | 0.12.28 | MIT OR Apache-2.0 |
| `reqwest` | 0.13.5 | MIT OR Apache-2.0 |
| `resolv-conf` | 0.7.6 | MIT OR Apache-2.0 |
| `ring` | 0.17.14 | Apache-2.0 AND ISC |
| `roaring` | 0.10.12 | MIT OR Apache-2.0 |
| `rpassword` | 7.5.5 | Apache-2.0 |
| `rtoolbox` | 0.0.6 | Apache-2.0 |
| `rust-ini` | 0.21.3 | MIT |
| `rustc-hash` | 2.1.5 | Apache-2.0 OR MIT |
| `rustc_version` | 0.4.1 | MIT OR Apache-2.0 |
| `rusticata-macros` | 4.1.0 | MIT/Apache-2.0 |
| `rustix` | 0.38.44 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `rustix` | 1.1.7 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `rustls` | 0.23.49 | Apache-2.0 OR ISC OR MIT |
| `rustls-native-certs` | 0.8.5 | Apache-2.0 OR ISC OR MIT |
| `rustls-pki-types` | 1.16.0 | MIT OR Apache-2.0 |
| `rustls-platform-verifier` | 0.7.1 | MIT OR Apache-2.0 |
| `rustls-platform-verifier-android` | 0.2.0 | MIT OR Apache-2.0 |
| `rustls-webpki` | 0.103.17 | ISC |
| `rustversion` | 1.0.23 | MIT OR Apache-2.0 |
| `ryu` | 1.0.23 | Apache-2.0 OR BSL-1.0 |
| `same-file` | 1.0.6 | Unlicense/MIT |
| `schannel` | 0.1.31 | MIT |
| `scopeguard` | 1.2.0 | MIT OR Apache-2.0 |
| `security-framework` | 3.7.0 | MIT OR Apache-2.0 |
| `security-framework-sys` | 2.17.0 | MIT OR Apache-2.0 |
| `semver` | 1.0.28 | MIT OR Apache-2.0 |
| `send_wrapper` | 0.6.0 | MIT/Apache-2.0 |
| `serde` | 1.0.230 | MIT OR Apache-2.0 |
| `serde_core` | 1.0.230 | MIT OR Apache-2.0 |
| `serde_derive` | 1.0.230 | MIT OR Apache-2.0 |
| `serde_json` | 1.0.157 | MIT OR Apache-2.0 |
| `serde_path_to_error` | 0.1.20 | MIT OR Apache-2.0 |
| `serde_spanned` | 0.6.9 | MIT OR Apache-2.0 |
| `serde_urlencoded` | 0.7.1 | MIT/Apache-2.0 |
| `sha1` | 0.10.7 | MIT OR Apache-2.0 |
| `sha1` | 0.11.0 | MIT OR Apache-2.0 |
| `sha1_smol` | 1.0.1 | BSD-3-Clause |
| `sha2` | 0.10.9 | MIT OR Apache-2.0 |
| `sha2` | 0.11.3 | MIT OR Apache-2.0 |
| `sha2-asm` | 0.6.4 | MIT |
| `sharded-slab` | 0.1.7 | MIT |
| `shlex` | 2.0.1 | MIT OR Apache-2.0 |
| `signal-hook` | 0.3.18 | Apache-2.0/MIT |
| `signal-hook-mio` | 0.2.5 | MIT OR Apache-2.0 |
| `signal-hook-registry` | 1.4.9 | MIT OR Apache-2.0 |
| `simd-adler32` | 0.3.10 | MIT |
| `simd_cesu8` | 1.2.1 | Apache-2.0 OR MIT |
| `simdutf8` | 0.1.5 | MIT OR Apache-2.0 |
| `siphasher` | 1.0.5 | MIT OR Apache-2.0 |
| `sirocco` | 0.4.3 | MIT OR Apache-2.0 |
| `slab` | 0.4.12 | MIT |
| `smallvec` | 1.16.6 | MIT OR Apache-2.0 |
| `smoltcp` | 0.14.0 | 0BSD |
| `socket2` | 0.6.7 | MIT OR Apache-2.0 |
| `spin` | 0.10.1 | MIT |
| `stable_deref_trait` | 1.2.1 | MIT OR Apache-2.0 |
| `storage-util` | 0.1.0 | MIT (AgentENV repository LICENSE) |
| `strsim` | 0.11.1 | MIT |
| `strum` | 0.27.2 | MIT |
| `strum_macros` | 0.27.2 | MIT |
| `subtle` | 2.6.1 | BSD-3-Clause |
| `syn` | 1.0.109 | MIT OR Apache-2.0 |
| `syn` | 2.0.119 | MIT OR Apache-2.0 |
| `syn` | 3.0.10 | MIT OR Apache-2.0 |
| `sync_wrapper` | 1.0.3 | Apache-2.0 |
| `synstructure` | 0.14.0 | MIT |
| `sysinfo` | 0.33.1 | MIT |
| `system-configuration` | 0.8.0 | MIT OR Apache-2.0 |
| `system-configuration-sys` | 0.6.0 | MIT OR Apache-2.0 |
| `tabled` | 0.16.0 | MIT |
| `tabled_derive` | 0.8.0 | MIT |
| `tagptr` | 0.2.0 | MIT/Apache-2.0 |
| `tar` | 0.4.47 | MIT OR Apache-2.0 |
| `tempfile` | 3.27.0 | MIT OR Apache-2.0 |
| `thiserror` | 1.0.69 | MIT OR Apache-2.0 |
| `thiserror` | 2.0.21 | MIT OR Apache-2.0 |
| `thiserror-impl` | 1.0.69 | MIT OR Apache-2.0 |
| `thiserror-impl` | 2.0.21 | MIT OR Apache-2.0 |
| `thread_local` | 1.1.10 | MIT OR Apache-2.0 |
| `time` | 0.3.55 | MIT OR Apache-2.0 |
| `time-core` | 0.1.9 | MIT OR Apache-2.0 |
| `time-macros` | 0.2.32 | MIT OR Apache-2.0 |
| `tiny-keccak` | 2.0.2 | CC0-1.0 |
| `tinystr` | 0.8.5 | Unicode-3.0 |
| `tinyvec` | 1.13.3 | Zlib OR Apache-2.0 OR MIT |
| `tls-parser` | 0.12.2 | MIT/Apache-2.0 |
| `tokio` | 1.55.0 | MIT |
| `tokio-macros` | 2.7.2 | MIT |
| `tokio-rustls` | 0.26.6 | MIT OR Apache-2.0 |
| `tokio-stream` | 0.1.19 | MIT |
| `tokio-tungstenite` | 0.29.0 | MIT |
| `tokio-util` | 0.7.20 | MIT |
| `toml` | 0.8.23 | MIT OR Apache-2.0 |
| `toml_datetime` | 0.6.11 | MIT OR Apache-2.0 |
| `toml_datetime` | 1.1.3+spec-1.1.0 | MIT OR Apache-2.0 |
| `toml_edit` | 0.22.27 | MIT OR Apache-2.0 |
| `toml_edit` | 0.25.22+spec-1.1.0 | MIT OR Apache-2.0 |
| `toml_parser` | 1.1.7+spec-1.1.0 | MIT OR Apache-2.0 |
| `toml_write` | 0.1.2 | MIT OR Apache-2.0 |
| `tower` | 0.5.3 | MIT |
| `tower-http` | 0.6.11 | MIT |
| `tower-layer` | 0.3.3 | MIT |
| `tower-service` | 0.3.3 | MIT |
| `tracing` | 0.1.44 | MIT |
| `tracing-attributes` | 0.1.31 | MIT |
| `tracing-core` | 0.1.37 | MIT |
| `tracing-log` | 0.2.0 | MIT |
| `tracing-subscriber` | 0.3.23 | MIT |
| `try-lock` | 0.2.5 | MIT |
| `tungstenite` | 0.29.0 | MIT OR Apache-2.0 |
| `typenum` | 1.20.1 | MIT OR Apache-2.0 |
| `unarray` | 0.1.4 | MIT OR Apache-2.0 |
| `unicode-ident` | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| `unicode-normalization` | 0.1.26 | (MIT OR Apache-2.0) AND Unicode-3.0 |
| `unicode-width` | 0.1.11 | MIT/Apache-2.0 |
| `unicode-width` | 0.2.3 | MIT OR Apache-2.0 |
| `unicode-xid` | 0.2.6 | MIT OR Apache-2.0 |
| `untrusted` | 0.9.0 | ISC |
| `url` | 2.5.9 | MIT OR Apache-2.0 |
| `utf8_iter` | 1.1.0 | Apache-2.0 OR MIT |
| `utf8parse` | 0.2.2 | Apache-2.0 OR MIT |
| `utf_types` | 1.0.0 | Apache-2.0 OR MIT |
| `uuid` | 1.30.0 | Apache-2.0 OR MIT |
| `uuid-rng-internal` | 1.30.0 | Apache-2.0 OR MIT |
| `valuable` | 0.1.1 | MIT |
| `version_check` | 0.9.5 | MIT/Apache-2.0 |
| `vte` | 0.15.0 | Apache-2.0 OR MIT |
| `walkdir` | 2.5.0 | Unlicense/MIT |
| `want` | 0.3.2 | MIT |
| `wasi` | 0.11.1+wasi-snapshot-preview1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `wasip2` | 1.0.4+wasi-0.2.12 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `wasm-bindgen` | 0.2.130 | MIT OR Apache-2.0 |
| `wasm-bindgen-futures` | 0.4.80 | MIT OR Apache-2.0 |
| `wasm-bindgen-macro` | 0.2.130 | MIT OR Apache-2.0 |
| `wasm-bindgen-macro-support` | 0.2.130 | MIT OR Apache-2.0 |
| `wasm-bindgen-shared` | 0.2.130 | MIT OR Apache-2.0 |
| `wasm-streams` | 0.4.2 | MIT OR Apache-2.0 |
| `wasm-streams` | 0.5.0 | MIT OR Apache-2.0 |
| `web-sys` | 0.3.107 | MIT OR Apache-2.0 |
| `web-time` | 1.1.0 | MIT OR Apache-2.0 |
| `webpki-root-certs` | 1.0.12 | CDLA-Permissive-2.0 |
| `webpki-roots` | 1.0.12 | CDLA-Permissive-2.0 |
| `widestring` | 1.2.1 | MIT OR Apache-2.0 |
| `winapi` | 0.3.9 | MIT/Apache-2.0 |
| `winapi-i686-pc-windows-gnu` | 0.4.0 | MIT/Apache-2.0 |
| `winapi-util` | 0.1.11 | Unlicense OR MIT |
| `winapi-x86_64-pc-windows-gnu` | 0.4.0 | MIT/Apache-2.0 |
| `windows` | 0.57.0 | MIT OR Apache-2.0 |
| `windows-core` | 0.57.0 | MIT OR Apache-2.0 |
| `windows-core` | 0.62.2 | MIT OR Apache-2.0 |
| `windows-implement` | 0.57.0 | MIT OR Apache-2.0 |
| `windows-implement` | 0.60.2 | MIT OR Apache-2.0 |
| `windows-interface` | 0.57.0 | MIT OR Apache-2.0 |
| `windows-interface` | 0.59.3 | MIT OR Apache-2.0 |
| `windows-link` | 0.100.0 | MIT OR Apache-2.0 |
| `windows-link` | 0.101.0 | MIT OR Apache-2.0 |
| `windows-link` | 0.2.1 | MIT OR Apache-2.0 |
| `windows-registry` | 0.101.0 | MIT OR Apache-2.0 |
| `windows-result` | 0.1.2 | MIT OR Apache-2.0 |
| `windows-result` | 0.101.0 | MIT OR Apache-2.0 |
| `windows-result` | 0.4.1 | MIT OR Apache-2.0 |
| `windows-strings` | 0.101.0 | MIT OR Apache-2.0 |
| `windows-strings` | 0.5.1 | MIT OR Apache-2.0 |
| `windows-sys` | 0.101.0 | MIT OR Apache-2.0 |
| `windows-sys` | 0.52.0 | MIT OR Apache-2.0 |
| `windows-sys` | 0.59.0 | MIT OR Apache-2.0 |
| `windows-sys` | 0.61.2 | MIT OR Apache-2.0 |
| `windows-targets` | 0.52.6 | MIT OR Apache-2.0 |
| `windows_aarch64_gnullvm` | 0.52.6 | MIT OR Apache-2.0 |
| `windows_aarch64_msvc` | 0.52.6 | MIT OR Apache-2.0 |
| `windows_i686_gnu` | 0.52.6 | MIT OR Apache-2.0 |
| `windows_i686_gnullvm` | 0.52.6 | MIT OR Apache-2.0 |
| `windows_i686_msvc` | 0.52.6 | MIT OR Apache-2.0 |
| `windows_x86_64_gnu` | 0.52.6 | MIT OR Apache-2.0 |
| `windows_x86_64_gnullvm` | 0.52.6 | MIT OR Apache-2.0 |
| `windows_x86_64_msvc` | 0.52.6 | MIT OR Apache-2.0 |
| `winnow` | 0.7.15 | MIT |
| `winnow` | 1.0.5 | MIT |
| `wit-bindgen` | 0.57.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `writeable` | 0.6.4 | Unicode-3.0 |
| `xattr` | 1.7.0 | MIT OR Apache-2.0 |
| `yoke` | 0.8.4 | Unicode-3.0 |
| `yoke-derive` | 0.8.4 | Unicode-3.0 |
| `zerocopy` | 0.8.66 | BSD-2-Clause OR Apache-2.0 OR MIT |
| `zerocopy-derive` | 0.8.66 | BSD-2-Clause OR Apache-2.0 OR MIT |
| `zerofrom` | 0.1.8 | Unicode-3.0 |
| `zerofrom-derive` | 0.1.8 | Unicode-3.0 |
| `zeroize` | 1.9.2 | Apache-2.0 OR MIT |
| `zerotrie` | 0.2.5 | Unicode-3.0 |
| `zerovec` | 0.11.9 | Unicode-3.0 |
| `zerovec-derive` | 0.11.7 | Unicode-3.0 |
| `zlib-rs` | 0.6.10 | Zlib |
| `zmij` | 1.0.23 | MIT |
| `zstd` | 0.13.6 | BSD-3-Clause |
| `zstd-safe` | 7.4.2 | BSD-3-Clause |
| `zstd-sys` | 2.2.0+zstd.1.6.0 | BSD-3-Clause AND BSD-2-Clause |

## Go module dependencies

| Module | License | License source |
|---|---|---|
| `github.com/cespare/xxhash/v2` | MIT | https://github.com/cespare/xxhash/blob/v2.3.0/LICENSE.txt |
| `github.com/compose-spec/compose-go/v2` | Apache-2.0 | https://github.com/compose-spec/compose-go/blob/v2.18.0/LICENSE |
| `github.com/compose-spec/compose-go/v2/dotenv` | MIT | https://github.com/compose-spec/compose-go/blob/v2.18.0/dotenv/LICENSE |
| `github.com/distribution/reference` | Apache-2.0 | https://github.com/distribution/reference/blob/v0.5.0/LICENSE |
| `github.com/docker/go-connections/nat` | Apache-2.0 | https://github.com/docker/go-connections/blob/v0.4.0/LICENSE |
| `github.com/go-viper/mapstructure/v2` | MIT | https://github.com/go-viper/mapstructure/blob/v2.4.0/LICENSE |
| `github.com/mattn/go-shellwords` | MIT | https://github.com/mattn/go-shellwords/blob/v1.0.12/LICENSE |
| `github.com/moby/patternmatcher` | Apache-2.0 | https://github.com/moby/patternmatcher/blob/v0.6.1/LICENSE |
| `github.com/opencontainers/go-digest` | Apache-2.0 | https://github.com/opencontainers/go-digest/blob/v1.0.0/LICENSE |
| `github.com/redis/go-redis/v9` | BSD-2-Clause | https://github.com/redis/go-redis/blob/v9.24.1/LICENSE |
| `github.com/santhosh-tekuri/jsonschema/v6` | Apache-2.0 | https://github.com/santhosh-tekuri/jsonschema/blob/v6.0.1/LICENSE |
| `github.com/sirupsen/logrus` | MIT | https://github.com/sirupsen/logrus/blob/v1.10.1/LICENSE |
| `github.com/xhit/go-str2duration/v2` | BSD-3-Clause | https://github.com/xhit/go-str2duration/blob/v2.1.0/LICENSE |
| `go.uber.org/atomic` | MIT | https://github.com/uber-go/atomic/blob/v1.12.0/LICENSE.txt |
| `go.yaml.in/yaml/v4` | Apache-2.0 | https://github.com/yaml/go-yaml/blob/v4.0.0/LICENSE |
| `golang.org/x/sync` | BSD-3-Clause | https://cs.opensource.google/go/x/sync/+/v0.24.0:LICENSE |
| `golang.org/x/sys` | BSD-3-Clause | https://cs.opensource.google/go/x/sys/+/v0.50.0:LICENSE |
| `golang.org/x/text` | BSD-3-Clause | https://cs.opensource.google/go/x/text/+/v0.41.0:LICENSE |
| `gopkg.in/yaml.v3` | MIT | https://github.com/go-yaml/yaml/blob/v3.0.1/LICENSE |

## VPhoneHypervisor

`nai-vmm-vphone` links the static VPhoneHypervisor library built from [Lakr233/vphone-cli at ee2d12b](https://github.com/Lakr233/vphone-cli/blob/ee2d12b0161fd58b3745f762b7397e20505d1713/LICENSE). The Nix runtime includes the upstream MIT license and copyright notice in `share/doc/nai/LICENSE.VPhoneHypervisor`.

## Ambrosia firmware

The `ambrosia.bin` firmware is built from source and is distributed under `GPL-2.0-or-later OR LGPL-3.0-or-later`. Its linked Rust crates and their license texts are listed in [THIRD-PARTY-AMBROSIA.md](THIRD-PARTY-AMBROSIA.md).

## Native dependencies of the optional disk tools

The Nix package installs the following upstream notices in `share/doc/nai-pack/`.

| Component | License | Installed notice |
|---|---|---|
| [PureDarwin libapfsrw](https://github.com/nai-virt/PureDarwin/tree/df95ebf88921f6a178ed4ef1ab6844b65543ccf0/projects/libapfsrw) | MIT | Text below |
| Apple LZFSE | BSD-3-Clause | `LICENSE.lzfse` |
| Corellium libzbitmap | MIT | `LICENSE.libzbitmap` |
| utf8proc and Unicode data | MIT and Unicode data terms | `LICENSE.utf8proc.md` |
| [e2fsprogs](https://kernel.googlesource.com/pub/scm/fs/ext2/e2fsprogs/+/refs/heads/master/NOTICE) | GNU Library GPL v2 for libext2fs, MIT-style for libcom_err, GPL v2 for the separate command-line tools | `NOTICE.e2fsprogs` |

### PureDarwin libapfsrw

```text
MIT License

Copyright (c) 2026 The PureDarwin Project

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
associated documentation files (the "Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the
following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial
portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT
LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO
EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER
IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE
USE OR OTHER DEALINGS IN THE SOFTWARE.
```
