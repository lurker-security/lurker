# Console output and logs

Doctor, Setup, Verify and Build show host checks, current work, completed
counts and elapsed time. A terminal updates one row per host in place and
uses colour for status. Redirected output uses plain progress lines.
`NO_COLOR` disables colour. JSON commands keep standard output as JSON.

For managed jobs, the [command center](COMMAND_CENTER.md#state-and-logs)
shows the log and progress for each attempt across all three clients.

## Progress and final results

The console shows progress, errors, warnings and useful notes. Successful
check details stay in the detailed logs. A count appears only when the
worker supplies it. The tool does not estimate compiler completion.
Setup shows observed check counts. Build shows completed steps within the
active build or packaging phase.

The final section lists every selected host. Its last line gives the result
for the full operation and counts ready, blocked and failed hosts. A ready
host cannot hide a failed host. Exit rules stay the same. Read the host
status and error details with the exit code.

Doctor checks the host lock without acquiring or releasing it. An owned
or unreadable lock blocks readiness. Doctor names the owning operation when
it can read it. Build reports that owner if acquisition fails. Neither
command deletes a lock to obtain a ready result.

## Log files

Each coordinator operation has these files, relative to its directory.

| File | Contents |
| --- | --- |
| `process.log` | Detailed coordinator events, host results, collected command output and diagnostics. |
| `hosts/HOST_ID/host.log` | Detailed events, results and collected output for one host. |
| `summary.log` | Final host statuses, errors, warnings, actions and log locations. No progress animation or colour. |
| `results.json` | Structured results for scripts and reports. |

Setup uses `output_root/environment/OPERATION_ID/`. Doctor uses
`output_root/environment/doctor/OPERATION_ID/`. Build uses
`output_root/build/OPERATION_ID/`. A resume or collection appends detailed
logs and replaces the summary with the current final result.

Keep the operation directory with its report. Original command journals and
verified Build evidence remain in their existing locations. The combined
host log makes collected output readable in one file. It does not replace
evidence used for verification. Build summarizes each stage in the host log
and saves the full record in `process.log` and `results.json`.

## Collection and interruptions

Workers remain detached. The coordinator collects bounded log updates over
SSH at most once per minute for Setup and once every five seconds for
Build. It collects again when a worker finishes. Saved offsets prevent
repeated collection of the same bytes after a resume. Local package-playbook
output is added to the host log while it runs. It has no colour or decorative
banners.

A log transfer failure produces a warning and the remote log location. It
does not change a worker result. Final log collection has a 30-second limit
per host. If it is incomplete, the summary says so. Remaining native logs
stay on the host.

On Ctrl-C or SIGTERM, the coordinator saves a partial summary. Hosts with
no final result show `INTERRUPTED`. Remote workers can still be active.
Resume or collect the original operation. A forced kill or loss of power
cannot write a final summary.
