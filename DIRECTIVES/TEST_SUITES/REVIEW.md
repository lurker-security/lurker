# Specification stress test

The product source for this review is `5794715`. The checks below used repository files, archived observations and synthetic report inputs.
They did not run a product build or change a test host.

## Source and case coverage

| Check | Input | Observed result |
| --- | --- | --- |
| Source inventory | Git tree at the product revision | The inventory contained 1210 tracked files, including 1194 text files. The text scan included all 505 DIRECTIVES files and all 254 Markdown files. |
| Host selection | Parsed site TOML and `scripts/remote-test/hosts.json` | The eleven IDs, native OS names and architectures matched. Each example host used a distinct SSH alias. |
| Filesystem selection | Project README filesystem table and the six OS profiles | All 60 OS/filesystem cells matched. Expansion to eleven hosts gave 93 writable cells, four reader-only cells and 13 outside the profile. |
| Legacy test entry points | The names in HARNESS_MAP.md and each top-level `scripts/test-*` path | All 45 scripts had a destination. No script name occurred twice. |
| Case identity | Catalog tables in this directory | The review found 88 host case families and 19 coordinator acceptance cases. All IDs were unique. Storage tuple expansion adds individual executions. |
| Fixture integrity | Original three PDFs, original text, and the append constants in `scripts/test-mounted-payload.py` | The four initial file lengths and hashes matched. The generated page and both updated file hashes matched. |
| DragonFly ABI | `native/folder/gocryptfs/dragonfly/adapter_test.go` | Nine named pure controls were present. The five mounted backing cases remain separate product assertions. |

The 110 cells describe intended disk coverage. A cell with several backends, devices or filesystems at different layers needs separate case evidence.

## Cases that distinguish similar outcomes

| Use case | Source observation | Required distinction |
| --- | --- | --- |
| Existing read-only filesystem | The archived automatic-reader summary contained four successful imports and one failed OpenBSD XFS observer attempt. | Preserve the first failure. The later XFS read used native mount flags. Only the four reader tuples receive read coverage. |
| File credentials | The archived OpenBSD file-encryption receipt recorded 20 restores and three wrong-password rejections. | Count each restore and rejection within its named case. A missing CMS provider cannot erase age observations. |
| Close retry | The NetBSD NTFS/CryFS investigation recorded an initial busy close and a later successful ordinary close. | Record the first-close result in N04. Keep later cleanup on its own step. |
| Driver provenance | The install history contains FreeBSD CryFS results from before withdrawal of the durability patch. | Check the installed patch inventory in F03. Old receipts cannot qualify the vanilla package. |
| Storage stall | The DragonFly storage incident left a live worker with uncertain completion. | Preserve its owner and case evidence. SSH availability alone cannot authorize another launch. |
| Desktop evidence | The DragonFly directory closeout covered installed CLI and helper operations. | Require fresh UI input and observations for S06. A previous helper result cannot satisfy it. |

The reader source is `DIRECTIVES/PLAN/FILESYSTEM_ROUND/AUTOMATIC_READERS_20261129.md`.
The file credential totals are consistent with `DIRECTIVES/PLAN/FILE_ENCRYPTION.md`.
The archived machine inputs were `target/goal-validation/automatic-readers-20261129/native-summary.json` and the OpenBSD file-encryption receipt.
A clean clone does not require those private archives to run a future round.

## Report stress results

The template ran with Jinja 3.1.6 and strict field checks. Eight synthetic inputs produced both HTML views.
An independent classification check exercised ten combinations of transfer, revision, recipe, steps and status.

| Input | Observed result |
| --- | --- |
| Eleven passing hosts | The summary showed 11 PASS. The detail contained eleven cases. |
| Ten passing hosts and one absent host | The absent host remained visible. The outcome was INCOMPLETE. |
| 1111 cases on eleven hosts | The summary showed 303 PASS and 202 each for FAIL, BLOCKED, MISSING and INVALID. It displayed 20 exceptions and the omitted count of 788. |
| Empty, invalid and blocked host scopes | Each view rendered. The empty scope had no progress bar. No link targeted an absent log. |
| One host with a pass and a failure | The host summary showed FAIL. The exception link resolved to the correct case. |
| Long UTF-8 log with markup | The detail showed escaped text and a bounded excerpt. The local link preserved the complete log. |
| Repeat render | Identical inputs produced identical HTML bytes. All file links and case anchors resolved. |

Chromium opened the mixed report at widths of 1280 and 375 pixels.
The document width matched the viewport at both widths. Wide tables had their own scroll areas.
The detail page contained 1111 case articles. The selected exception reached its case anchor.
The report loaded no external resource and executed no page script.

CONTROL_TESTS.md supplies the portable acceptance vectors for the future implementation.
The synthetic checks verify the specification and the HTML template. Native qualification requires fresh receipts from the eleven hosts.
