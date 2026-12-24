# Tool output and logs

## Request

Use a separate worktree. Improve the output and logs for `lurker-env`,
`lurker-env doctor` and `lurker-build`. Keep the implementation simple.
Make the output clear, detailed and easy to read. Use colour and inline
progress in a terminal. Show the result for every host and the whole run.

Keep one detailed log per host, one detailed log for the full operation,
and one plain-text final summary. Collect host logs at intervals and at
completion. A lost connection must not stop a host worker.

## Scope

Change output, diagnostic messages and log collection. Keep the existing
execution, ownership, acceptance and exit rules. Work on the coordinator.
Use focused local checks. Do not start or change live host operations.

## Plan

- [x] Review the current output, reports and host log paths.
- [x] Add shared terminal progress and plain-text log output.
- [x] Integrate Setup and Doctor. Show host lock ownership in Doctor.
- [x] Integrate Build. Show the owner when a host lock blocks a build.
- [x] Collect one detailed host log at intervals and at completion.
- [ ] Check success, failure, blocked hosts, connection loss, plain output,
      JSON output, interruptions and saved summaries.
- [x] Update the owning specifications. Remove this plan when complete.
- [ ] Commit and push each finished change.

## Decisions

- Keep remote jobs detached. Collect logs over SSH. Use bounded requests
  and offsets. Do not keep a second permanent SSH stream per host.
- Use terminal control codes only on a terminal. Support `NO_COLOR`.
- Keep colour and cursor control codes out of log files and JSON output.
- Show counts for real checks or steps. Do not invent a percentage for
  a compiler or external command that supplies no progress count.
- Keep full diagnostics in detailed logs. Show the cause, affected path,
  action and log path in the final summary.
- Keep successful check details out of the scrolling output. Show errors,
  warnings and useful notes. Keep compact progress and final host counts.
