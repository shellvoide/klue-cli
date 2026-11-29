# KLUE CLI

`klue` is the command-line interface for [KLUE](https://klue.shellvoide.com), Shellvoide's penetration testing platform. It works against any KLUE deployment through that deployment's HTTP API, so the work you do in the dashboard (scans, findings, reports) can also be done from a terminal, a script or a CI pipeline.

> **Status: early development.** The binary builds and runs, but it has no commands yet. Nothing is released, so build from source to try it.

## Build from source

You need [rustup](https://rustup.rs). The Rust version is pinned in `rust-toolchain.toml`, and rustup installs it on the first build. On Windows, rustup's installer also offers to install the Visual Studio C++ build tools that Rust needs to link.

```sh
git clone https://github.com/shellvoide/klue-cli
cd klue-cli
cargo build --release
./target/release/klue --help
```

To put `klue` on your `PATH` (it goes in `~/.cargo/bin`):

```sh
cargo install --path . --locked
```

## Development

```sh
cargo fmt
cargo clippy --all-targets -- -D warnings
cargo test
```

CI runs the same checks on Linux, macOS and Windows for every pull request and every push to `main`.

## License

[LGPL-2.1](LICENSE)
