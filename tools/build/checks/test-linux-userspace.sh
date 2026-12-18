#!/usr/bin/env bash
# Every operation uses the calling user and newly allocated disposable files.
set -euo pipefail
if [[ $EUID == 0 ]]; then
    echo 'Run the userspace suite as your login user, without sudo.' >&2
    exit 1
fi
lurker_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
cd "$lurker_root"
export LURKER_USERSPACE_DIR=${LURKER_USERSPACE_DIR:-$lurker_root/lurker/target/release/userspace}
# An explicit legacy full SDK may still provide its own driver for development.
if [[ -z ${LURKER_FILESYSTEM_HELPER:-} && -x $LURKER_USERSPACE_DIR/lurker-fs ]]; then
    export LURKER_FILESYSTEM_HELPER=$LURKER_USERSPACE_DIR/lurker-fs
else
    export LURKER_FILESYSTEM_HELPER=${LURKER_FILESYSTEM_HELPER:-/usr/local/libexec/lurker-fs}
fi
# Independent development controls. This path neither changes the compiled
# policy nor advertises a new installed route. Supply an assigned guest.
if [[ ${1:-} == --luks1 || ${1:-} == --luks2 ]]; then
    if [[ $# != 1 || ! -x $LURKER_USERSPACE_DIR/lurker-luks || ! -x $LURKER_FILESYSTEM_HELPER ]]; then
        echo 'Choose one LUKS version and supply its private engine and filesystem prerequisite.' >&2
        exit 1
    fi
    runtime=${XDG_RUNTIME_DIR:-/run/user/$EUID}
    if [[ ! -d $runtime || $(realpath -- "$runtime") != "$runtime" ||
          $(stat -c %u:%a -- "$runtime") != "$EUID:700" ]]; then
        echo 'Set XDG_RUNTIME_DIR to an assigned, absolute, private directory owned by the test account (0700).' >&2
        exit 1
    fi
    umask 077
    export LURKER_TEST_METHOD=${1#--}
    LURKER_DISPOSABLE_VAULT_TEST=$(mktemp -d "$runtime/lurker-vault-test.XXXXXXXX")
    export LURKER_DISPOSABLE_VAULT_TEST
    printf 'Private fixture directory %s\n' "$LURKER_DISPOSABLE_VAULT_TEST"
    target=userspace::luks::tests::disposable_user_btrfs_round_trip
    args=(test --manifest-path lurker/Cargo.toml --locked --offline -p lurker-core --lib)
    cargo "${args[@]}" -- --ignored --list --exact "$target" | grep -Fx "$target: test"
    for LURKER_TEST_CIPHER in aes serpent twofish; do
        for LURKER_TEST_CREDENTIAL in passphrase keyfile; do
            export LURKER_TEST_CIPHER LURKER_TEST_CREDENTIAL
            printf 'Testing %s %s %s\n' "$LURKER_TEST_METHOD" "$LURKER_TEST_CIPHER" "$LURKER_TEST_CREDENTIAL"
            cargo "${args[@]}" -- --ignored --exact "$target" --nocapture --test-threads=1
        done
    done
    rmdir -- "$LURKER_DISPOSABLE_VAULT_TEST"
    exit 0
fi

if [[ ! -x $LURKER_USERSPACE_DIR/lurker-veracrypt || ! -x $LURKER_FILESYSTEM_HELPER ]]; then
    echo 'Build private crypto with --crypto-only and install the host filesystem prerequisite; see DIRECTIVES/ENVIRONMENT_SETUP/native/linux-userspace/HOST_FILESYSTEM.md.' >&2
    exit 1
fi

cargo test --manifest-path lurker/Cargo.toml --locked --offline -p lurker-core --test userspace_workflows \
    -- --ignored --nocapture --test-threads=1 "$@"
