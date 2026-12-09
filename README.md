# ore-plugin-abi

Standalone C ABI header and zero-dependency Rust SDK for **Ore** native plugins (`ORE_PLUGIN_ABI_VERSION = 2`).

> **Early development:** This ABI is in early development and open to suggestions as Ore's plugin ecosystem grows.

## Rust plugin usage

Add `ore-plugin-abi` directly to your plugin crate's `Cargo.toml` — no Ore source tree required:

```toml
[dependencies]
ore-plugin-abi = { git = "https://github.com/Grand-PES/ore-plugin-abi.git", branch = "main" }
```

## C / C++ plugin usage

Copy or include [`include/ore_plugin.h`](include/ore_plugin.h) directly and export `ore_plugin_init(const OreHostApi *host)` with `ORE_PLUGIN_ABI_VERSION`.

## Verification

```sh
cargo test
cargo clippy --all-targets -- -D warnings
```
