# Targeted developer verification

Run these checks on the corresponding native host with disposable fixtures. See [Build checks](../BUILD_AND_PACKAGING/CHECKS.md) for full workspace validation and [package QA](PACKAGE_INSTALLATION.md) for installation checks.

```sh
cargo check --manifest-path lurker/Cargo.toml --workspace --locked
cargo test --manifest-path lurker/Cargo.toml --workspace --locked
# Linux: native keyslot tests on disposable headers, no root needed
cargo test --manifest-path lurker/Cargo.toml -p lurker-core --test keyslots_native -- --ignored --test-threads=1
cargo build --manifest-path lurker/Cargo.toml -p lurker-cli -p lurker-helper
python tools/lurker-lab/scripts/checks/test-credentials.py lurker/target/debug
# Linux: keyfile create/mount/persistence matrix using disposable loops and files
./tools/lurker-lab/scripts/checks/test-linux-core.sh keyfile_round_trips
# Linux: run as your normal user after building the userspace helpers
./tools/lurker-lab/scripts/checks/test-linux-userspace.sh
# macOS: native create/mount/remount/error tests using disposable files
cargo test --manifest-path lurker/Cargo.toml -p lurker-core --test macos_native -- --ignored --test-threads=1
cargo test --manifest-path lurker/Cargo.toml -p lurker-helper --test macos_native -- --include-ignored --test-threads=1
cargo build --manifest-path lurker/Cargo.toml -p lurker-cli
python3 tools/lurker-lab/scripts/checks/macos_cli.py
```
