# Targeted developer verification

Run these checks on the corresponding native host with disposable fixtures. See [Build checks](../BUILD_AND_PACKAGING/CHECKS.md) for full workspace validation and [package QA](PACKAGE_INSTALLATION.md) for installation checks.

```sh
cargo check --workspace --locked
cargo test --workspace --locked
# Linux: native keyslot tests on disposable headers, no root needed
cargo test -p lurker-core --test keyslots_native -- --ignored --test-threads=1
cargo build -p lurker-cli -p lurker-helper
python scripts/checks/test-credentials.py target/debug
# Linux: keyfile create/mount/persistence matrix using disposable loops and files
./scripts/checks/test-linux-core.sh keyfile_round_trips
# Linux: run as your normal user after building the userspace helpers
./scripts/checks/test-linux-userspace.sh
# macOS: native create/mount/remount/error tests using disposable files
cargo test -p lurker-core --test macos_native -- --ignored --test-threads=1
cargo test -p lurker-helper --test macos_native -- --include-ignored --test-threads=1
cargo build -p lurker-cli
python3 scripts/checks/macos_cli.py
```
