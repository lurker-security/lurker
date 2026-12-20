# Backend discovery and tool selection

Status — TODO

## Desired outcome

The CLI and desktop can query one description of each backend and target.
Each request checks only the tools its operation needs.

## Work

1. Define a registry in `lurker-core` for each OS adapter. Record source
   types, operations, credentials, filesystem choices, authorization,
   prerequisites and implementation version. Keep profiles in code.
2. Check each operation against its tool requirements. Limit the Linux
   `ToolPaths` checks to actual requirements. Preserve the existing early
   dispatch for directory engines and the separate macOS path.
3. Distinguish an unsupported OS, an unimplemented selection, an absent
   or incompatible bundled component, a missing external driver and a
   request that needs authorization. Expose the same result to both clients.
4. Verify that removing an unrelated tool leaves other operations usable
   and that an incompatible helper rejects a request before execution.
5. Resolve [file vault privileges](../SPECS/ARCHITECTURE.md#core-invariants)
   by method, source and operation. Return crypto authority, any required
   filesystem authorization and the reason for each disabled choice.
6. Complete security review and native package qualification for each
   advertised mode. On Linux, test explicit mode selection and reopening
   the same file in both directions for LUKS1, LUKS2 and VeraCrypt.

The [current dispatch and integration rules](../SPECS/CATALOGS/PLATFORMS.md)
define the behavior that the change must preserve.
