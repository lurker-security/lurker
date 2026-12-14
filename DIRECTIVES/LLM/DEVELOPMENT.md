# Development policy

Use the [development environment and packaging index](../ENVIRONMENT_SETUP/README.md) and the [test suite and validation index](../TEST_SUITES/README.md). Edit on the coordinator, build on the target by default, and run tests on their native hosts. Commit coherent changes and identify the exact candidate used for qualification.

## First-release technique boundary

Use practical, proven upstream/OS capabilities and established integration
practices. Do not introduce an unproven Lurker invention to make an unsupported
capability appear supported. This applies to userspace security/allocator,
provider and lifecycle designs as well as kernel work. Preserve potentially
valuable experiments as inactive source samples and design/evidence notes under
`DIRECTIVES/INVENTIONS/`; remove their dependencies and activation from current
product, build, packaging and normal test workflows. Archive status is not
permission to resume or release an experiment. Future reconsideration requires
an explicit user decision and separate review.

## Kernel integration boundary

Lurker integrates established kernel capabilities; it does not act as an
experimental kernel developer. Judge a change by its provenance, maturity and
technical effect, not whether it is needed specifically to make Lurker work.
The phrase "Lurker-specific kernel patch" is not a reliable scope distinction.

**"Novel" means kernel code or behavior invented by Lurker. Applying an
established pre-made patch does not count as injecting novel code**, even when
that patch changes kernel code or is applied specifically to enable Lurker.
Selecting existing kernel parameters or configuration options, including before
building a kernel, is generally allowed. This is not a blanket ban on patches
or on newly written ordinary Lurker userspace code.

**Building a customized kernel to support Lurker is allowed.** Its differences
may consist of existing parameter/configuration selections and established
pre-made patches or documented guidelines associated with upstream/mainstream
projects. Provide the exact configuration changes, patch provenance and build
instructions so a competent OS user can inspect the settings, apply the same
established inputs and build the kernel themselves. Users must not need to
review, adopt or maintain kernel code invented by Lurker to use that route.
The distinction is established inputs versus Lurker-invented kernel code, not
stock versus customized kernel or whether source files are patched.

The distribution goal is ordinary downloadable software suitable for mainstream
Linux distribution and BSD repositories. Prefer setup that a technically
competent user of that OS can reproduce with established tools and instructions.
Selecting existing supported parameters and configuration options is generally
in scope. A reproducible customized configuration is acceptable; do not make
installation depend on maintaining kernel code invented by Lurker or getting
our new kernel behavior/interface accepted upstream.
Patch size alone does not establish suitability: a few lines can change an ABI
or shutdown ordering and create a lasting maintenance obligation. Routine Lurker
userspace fixes remain in scope; an established external filesystem capability
must supply the kernel behavior they use.

- **Allowed:** apply pre-made patches, or follow established patch/configuration
  guidance, for specific well-known upstream or mainstream kernel, driver or
  OS projects. Applying such a change for Lurker is still in scope. Building
  and testing that established configuration to verify Lurker integration is
  also in scope, subject to the round's host and scheduling restrictions.
- **Out of scope:** invent unproven, unknown or novel kernel code, kernel ABI
  changes, lifecycle hooks or experimental ports, then use this project to
  develop and validate that kernel work. A small patch or a passing local test
  does not make novel kernel development eligible. Newly publishing our own
  experimental patch does not turn it into an established upstream solution.

This boundary covers host boot kernels, kernel modules and kernels embedded in
native userspace tools such as LKL. Calling an embedded kernel a library does
not exempt its kernel changes. Conversely, ordinary userspace integration is
not automatically kernel development merely because it uses kernel APIs or
builds an established kernel-based tool.

Record the existing patch or relevant documented procedure, its upstream or
mainstream project, and the evidence that the approach is already established
and tested. Evaluate build, header and linker changes by what they do; neither
their pathname nor implementation language settles the classification. If a
route requires novel kernel development and no established alternative is
available, report the capability limitation and continue other in-scope work.
Eligible kernel-build work remains deferred until ordinary-route assessment is
finished unless the user explicitly starts a deferred job. Authorization to build a kernel does not authorize experimental kernel development.

## Parallel host development

1. Assign one development subagent to each build host. Use eleven assignments in parallel where resources permit. Keep a single owner for each host, including its assigned disposable fixtures. Give shared code, integration, the all-host run and final acceptance to the lead.
2. Before dispatch, give each agent a private brief. Include its host and permitted resources, code ownership, revision pins, previous evidence, exact tasks, commands, acceptance checks and stopping conditions. Keep briefs, site files, keys, logs and host reports outside Git.
3. Give each agent one assignment through completion. Have it record progress in its private notes and send one final summary. Escalate early only for a decision, a shared conflict or an unsafe condition that prevents further work. Continue independent work. Check at handoff or after an agreed deadline. Avoid routine polling.
4. Give each host to one operator at a time. End individual host work before the all-host run. The operator starts the console command. Scripts alone select cases, execute steps, evaluate assertions, collect evidence and render reports. No agent, model or OCR service participates in those operations.
