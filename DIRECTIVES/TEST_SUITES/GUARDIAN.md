# Native guardian component checks

Run on the selected native Unix host. Use an owned private output directory. These controls check protocol bytes and supervised lifecycle primitives. Mounted acceptance remains in the platform profiles.

```sh
cc -std=c11 -Wall -Wextra -Werror -O2 lurker/native/shared/lkl/tests/guardian-codec-control.c -o /private/owned/path/guardian-codec-control
/private/owned/path/guardian-codec-control lurker/native/shared/lkl/tests/released-clean-v2.hex lurker/native/shared/lkl/tests/char-provider-v2.hex
```

```sh
cc -std=c11 -Wall -Wextra -Werror -O2 lurker/native/shared/lkl/tests/guardian-runtime-control.c -o /private/owned/runtime-control
/private/owned/runtime-control /private/owned/new-runtime-fixtures
```

## FreeBSD bootstrap fixtures

The ignored test `native_new_filesystem_owner_and_persisted_core_bootstrap`
uses an absolute, root-controlled directory in `LURKER_GUARDIAN_FIXTURES`.
It contains the `payload/` directory and a `scripts/` directory. The latter
contains `native-caller-payload.py` and a copy of
[the mounted payload helper](../../tools/lurker-lab/scripts/checks/test-mounted-payload.py)
named `test-mounted-payload.py`. If a disposable device plan is assigned through
`LURKER_GUARDIAN_NATIVE_DEVICE_PLAN`, `LURKER_GUARDIAN_TEST_SERIAL` must match
both the plan and the device.
