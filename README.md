# KLUE CLI

`klue` is the command-line interface for [KLUE](https://klue.shellvoide.com), Shellvoide's penetration testing platform. It runs and manages pentests, application scans, code scans and APK scans, and triages their findings, from a terminal, a script or a CI pipeline.

It is built on KLUE's developer API (`/api/v1`) and does exactly what that API allows. You need a KLUE account with developer API access: an active Starter or Pro plan, or a Developer account.

## Install

macOS and Linux:

```sh
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/shellvoide/klue-cli/releases/latest/download/klue-cli-installer.sh | sh
```

Windows (PowerShell):

```powershell
powershell -ExecutionPolicy Bypass -c "irm https://github.com/shellvoide/klue-cli/releases/latest/download/klue-cli-installer.ps1 | iex"
```

The installer puts `klue` in `~/.local/bin` (on Windows `%USERPROFILE%\.local\bin`) and adds that folder to your `PATH`. Update later with `klue upgrade`.

Prebuilt binaries for macOS (Apple silicon and Intel), Linux (x86_64 and arm64) and Windows (x86_64) are on the [releases page](https://github.com/shellvoide/klue-cli/releases/latest). The Linux builds are made on Ubuntu 22.04 and need a glibc that recent; on older distributions or Alpine, [build from source](#build-from-source).

Every release file has a SHA-256 checksum and a GitHub build attestation, so you can check that it was built from this repository by its release workflow:

```sh
gh attestation verify klue-cli-x86_64-unknown-linux-gnu.tar.xz --repo shellvoide/klue-cli
```

## Sign in

```sh
klue auth login
```

`klue` prints a one-time code and opens KLUE in your browser. Check that the page shows the same code and approve. You sign in to KLUE in the browser as usual, with two-factor authentication if you use it. If KLUE asks you to log in first, open the link again afterwards.

Approving gives `klue` an ordinary developer API key named `KLUE CLI · <your computer's name>`. It works for 90 days, and signing in again on the same computer replaces it. You can see and revoke it any time in KLUE under **Settings → Developer API**. The key is kept in your operating system's keychain: Keychain on macOS, Credential Manager on Windows, the Secret Service (GNOME Keyring, KWallet) on Linux.

| Option | Use it when |
|---|---|
| `--scopes read,write,delete` | You also want to delete scans, findings and comments. The default is `read,write`. |
| `--no-browser` | This machine has no browser (SSH, a server). Open the printed link on any device. |
| `--insecure-storage` | There is no keychain (servers, containers). The key goes in `credentials.toml`, readable only by you. |
| `--with-token` | You already have a key. `klue auth login --with-token < key.txt` reads it from stdin. |

`klue auth status` shows who you are signed in as, the key's permissions and when it expires. `klue auth logout` revokes the key and forgets it.

### Other KLUE deployments

`klue` talks to `https://klue.shellvoide.com` unless you pick another KLUE with `--host`, the `KLUE_HOST` environment variable, or `klue config set host klue.example.com`. Each host has its own sign-in.

## Use in CI

In CI, skip `klue auth login`: create a key in **Settings → Developer API**, store it as a secret, and pass it in `KLUE_TOKEN`.

```sh
export KLUE_TOKEN=klue_…   # from your CI's secret store
klue code-scan run \
  --name "payments-service @ main" \
  --repo https://github.com/acme-fintech/payments-service --branch main \
  --wait --fail-on high
```

`run` creates the scan, starts it and, with `--wait`, follows it until it finishes. `--fail-on high` makes `klue` exit with code 10 when the scan found anything high or critical, which fails the pipeline. Code scans work on public GitHub repositories.

GitHub Actions:

```yaml
- name: Install klue
  run: curl --proto '=https' --tlsv1.2 -LsSf https://github.com/shellvoide/klue-cli/releases/latest/download/klue-cli-installer.sh | sh
- name: KLUE code scan
  env:
    KLUE_TOKEN: ${{ secrets.KLUE_TOKEN }}
  run: >
    klue code-scan run
    --name "${{ github.repository }} @ ${{ github.ref_name }}"
    --repo "https://github.com/${{ github.repository }}"
    --branch "${{ github.ref_name }}"
    --wait --fail-on high
```

## Commands

| Command | What it does |
|---|---|
| `klue auth` | `login`, `status`, `logout` |
| `klue pentest` | Penetration tests |
| `klue app-scan` | Application scans of web apps and APIs |
| `klue code-scan` | Code scans of GitHub repositories |
| `klue apk-scan` | APK scans of Android apps, including uploading the APK |
| `klue finding` | Findings from every scan type: `list`, `view`, `activity`, `status`, `comment`, `delete` |
| `klue api` | Call any developer API endpoint and print the response |
| `klue config` | Show and change settings |
| `klue completion` | Print a completion script for bash, zsh, fish, PowerShell or elvish |
| `klue upgrade` | Update to the latest release |
| `klue version` | Print the version |

Each scan type has the same core commands: `list`, `view`, `create`, `run` (create and start), `edit`, `start`, `continue` (run again from where a scan stopped, keeping its findings), `cancel`, `delete`, `watch` (follow a running scan), `logs` (the agent's log), `console` and `transcript` (the full console log and agent transcript). Some types have extras: `intel` (the test cases) for code scans, pentests and APK scans; `files` for code scans; `screenshots`, `requests` and `answer` (input a pentest asks you for) for pentests; `spec set` and `spec remove` (API spec files) for application scans and pentests; `upload`, `attach` and `detach` for APK scans. `klue <command> --help` lists everything with examples.

```sh
klue code-scan list --status running
klue code-scan view <scan-id>
klue code-scan watch <scan-id>
klue finding list --severity critical,high --status open
klue finding view <finding-id>
klue finding status <finding-id> resolved
klue finding comment add <finding-id> "Fixed in release 2026.10.3"
klue api GET /findings -q severity=critical
```

### Output and scripting

- `--json` prints KLUE's JSON response as it is, for `jq` and scripts.
- Results go to stdout; progress, warnings and errors go to stderr.
- `create` prints the new scan's ID on stdout: `id=$(klue code-scan create --name … --repo …)`.
- Deleting asks for confirmation. `--yes` answers it, and is required when there is no terminal to ask on.
- Colour is used only on terminals. `NO_COLOR=1` or `--no-color` turns it off.
- `-v` / `--verbose` shows each request and its status on stderr.
- On a terminal, control characters are removed from the text `klue` prints, because findings, logs and files can contain text from the scanned targets. Pipes and files get KLUE's data unchanged.
- Keep secrets, such as a test account's password or a one-time code a pentest asks for, off the command line, where your shell history keeps them. Put them in the `--body` file or use `--set key=@file`, and give `answer --value -` the code on stdin.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Error, network failure, KLUE server error, or a failed or cancelled scan with `--wait` |
| 2 | Usage error |
| 3 | Not signed in, or the key was refused (revoked, expired, missing a permission) |
| 4 | Not allowed by your plan (a feature or credits) |
| 5 | Not found |
| 6 | Invalid request, or the scan is in the wrong state (for example editing a running scan) |
| 7 | Too many requests, or no free scan slot, after retrying |
| 10 | `--fail-on` matched |

## Configuration

| Environment variable | Meaning |
|---|---|
| `KLUE_TOKEN` | Developer API key to use instead of the one saved by `klue auth login` |
| `KLUE_HOST` | KLUE to talk to (same as `--host`) |
| `KLUE_CONFIG_DIR` | Folder for settings and saved keys |
| `NO_COLOR` | Turn off colours |

Settings live in `~/.config/klue` (or `$XDG_CONFIG_HOME/klue`) on Linux and macOS, and in `%APPDATA%\klue` on Windows; `klue config path` prints the folder. It holds `config.toml` (settings), `hosts.toml` (who you are signed in as on each host, no secrets) and, only with `--insecure-storage`, `credentials.toml`.

## Build from source

You need [rustup](https://rustup.rs). The Rust version is pinned in `rust-toolchain.toml`, and rustup installs it on the first build. On Windows, rustup's installer also offers to install the Visual Studio C++ build tools that Rust needs to link.

```sh
cargo install --git https://github.com/shellvoide/klue-cli --locked
```

Or from a clone:

```sh
git clone https://github.com/shellvoide/klue-cli
cd klue-cli
cargo build --release
./target/release/klue --help
```

## Development

```sh
cargo fmt
cargo clippy --all-targets -- -D warnings
cargo test
```

CI runs the same checks on Linux, macOS and Windows for every pull request and every push to `main`.

Releases are built by [dist](https://github.com/axodotdev/cargo-dist) (`dist-workspace.toml`, `.github/workflows/release.yml`): set the version in `Cargo.toml`, then push a tag such as `v0.1.0`. The workflow builds every target, makes the installers and publishes a GitHub release.

## License

[Apache-2.0](LICENSE)
