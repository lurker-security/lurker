# Test script contract

Supply one coordinator, one host worker and a versioned recipe catalog with the future test suite.
Use the same worker interface on all six OS families.
Select the OS adapter by native identity and the Linux host profile by distribution ID.
Use SSH only for transport. All test actions and assertions execute on the selected host.

## Recipe records

| Record | Required fields and behavior |
| --- | --- |
| Host requirements | Host ID, observed OS release, architecture, running kernel, repository snapshot, package names and versions, tool locations, checksums and probes. Associate each capability with its dependent cases. |
| Input | Named file, origin, exact bytes or generation procedure, length and SHA-256. For private credentials, specify generation and transport only. |
| Build | Case ID, native target, ordered argv lists, login identity, working directory, allowlisted environment, dependency lock and output manifest. |
| Test | Catalog ID, dimensions, expected source and artifact, fixture setup, ordered assertions, deadlines, dependencies and cleanup inventory. |
| Assertion | Stable step ID, operation, identity, inputs, expected exit or signal, comparison rule, expected value and evidence destination. |
| Recovery | Triggering case, required resource identities, ordinary release steps and final probes. An uncertain identity retains the resource. |

Use typed parameters for paths, integers, host IDs, digests and case keys.
Pass parameters as individual argv elements. Never interpret a site value as shell code.
Read secrets from private descriptors or the tested terminal. Never retain input transcripts.
Support exact equality, byte equality, digest equality, set equality, integer range and required absence.
Freeze the expected diagnostic class for each rejected request. Exit status alone cannot prove correct refusal.
Use the suite revision to supply all comparison rules. Case results cannot select new commands or change expected values.

## Host version policy

Use the [upstream test machines](SCOPE.md#upstream-test-machines) as references.
Record the actual OS and tool versions. Keep the assigned OS, distribution and architecture checks.
The [native host profiles](../ENVIRONMENT_SETUP/HOSTS.md) describe packaging inputs.
An installer package pin does not set a test requirement.

Use a minimum compatible version when the operation has a known minimum.
Check the required capabilities on the selected executable and its libraries.
Block only dependent work if a check fails.

- For a NetBSD release build, check Bash 5 or later.
- For CMS passphrases and shared keys, check OpenSSL 3.0 or later. For
  ML-KEM recipients, check OpenSSL 3.6 or later. Verify the matching
  libcrypto and the required round trips. Apply these checks to the
  [CMS cases](FILE_CRYPTO.md), independently of the OpenBSD build.
- Keep exact identities for the package under test, locked test dependencies,
  verified fixtures and required patches. Verify kernel modules against the
  running kernel. A higher version alone cannot prove compatibility.

## Invocation and evidence

The worker accepts a verified plan, host ID and round directory. Refuse a mismatched plan or repeated launch token.
Run each operation with its declared identity. Resolve elevated executables from administrator-controlled locations.
Wrap existing harnesses only after checking their inputs, options, assertions, privilege and cleanup.
Replace historical usernames, absolute lab paths, debug binary defaults and cached run IDs with frozen typed inputs.
A harness-wide exit zero is insufficient when it skipped a required case. Import its individual observations.
Use a fixed reason code for every terminal action. A failed probe must name the affected capability.

The coordinator accepts a committed revision from any clean clone. It must work without the project lab inventory.
A site can use pinned package mirrors or a verified dependency cache.
A complete release of the future suite includes the host requirements, test recipes, fixtures and report template.
Reject an incomplete catalog before launch. No stage can call an LLM, invoke an AI agent or wait for a prose decision.
