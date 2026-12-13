# Storage fixtures

The test package includes the three PDFs in [the payload directory](../../tools/lurker-lab/src/lurker_lab/suites/payloads/).
The coordinator reads them locally and creates `page.txt` before dispatch. The URLs below identify the original sources only.
Do not download the PDFs or put them in a cache. Check each file against its fixed length and SHA-256 digest.
Never set an expected digest from test output. The [reader seed images](#reader-fixtures) have separate requirements.
Use [the mounted payload contract](MOUNTED_PAYLOAD.md) for the fixed input lock and native mount guard.

| File | Bytes | SHA-256 before use | Source |
| --- | ---: | --- | --- |
| bitcoin.pdf | 184292 | `b1674191a88ec5cdd733e4240a81803105dc412d6c6708d53ab94fc248f4f553` | https://bitcoin.org/bitcoin.pdf |
| ethereum.pdf | 597589 | `d67c009c5d5a0542c8288aee3c4d470b3e2dbe6e664f72f00011543608477fa9` | https://ethereum.github.io/yellowpaper/paper.pdf |
| transformer.pdf | 2215244 | `bdfaa68d8984f0dc02beaca527b76f207d99b666d31d1da728ee0728182df697` | https://arxiv.org/pdf/1706.03762 |
| page.txt | 1674 | `3dd28fcbabe78fd1a6e5e0a2d5a71761328ad9680cd07eaddfce4167b07db861` | Text below |

The following block is literal test data. Repeat the five lines six times. Use UTF-8 and one LF after each line.

```text
Lurker native filesystem qualification round.
Write bytes to newly encrypted storage, close, reopen, compare, append and verify again.
Use the downloaded Bitcoin, Ethereum and Transformer papers.
Unicode: Việt Nam — 日本語.
No historical receipt establishes this new run.
```

Use the `write`, `append` and `verify` phases of `scripts/test-mounted-payload.py`.
Select `--third-paper transformer.pdf`. After append, require these two digests and the original three PDF digests.

| File | Bytes | Final SHA-256 |
| --- | ---: | --- |
| page.txt | 1731 | `d75cfddb44bc2b7d10676e25e1ff75556e3e81eda9a9543bf838224a0b14a705` |
| second.txt | 54 | `762925d808ef8158e2ed9a3a059558dc9aa51a43bd03bc813301de17ff4bbb6f` |

## Reader fixtures

If you create the output directory before the run, give the coordinator login ownership and set mode `0700`.
Use the `fixtures/` subdirectory for the sealed reader bundle.

Supply versioned raw seed images with the suite fixture bundle.
Use one APFS seed for FreeBSD and OpenBSD, one XFS seed for OpenBSD and one compatible ext4 seed for OpenBSD.
Create the seeds on native writable filesystems before qualification. Include `bitcoin.pdf` and `page.txt` from the table above.
Close each seed normally. Publish its formatter options, partition layout, file length and SHA-256 in the fixture lock.
Use the [reader seed lock](recipes/reader-seeds.json) for the three verified image identities and formatter records.
Keep the sealed APFS and XFS images for repeat runs. Their formatter can produce different image bytes on a later run.
The recorded ext4 procedure reproduced the locked bytes.
For OpenBSD ext4, disable 64bit, metadata_csum_seed and orphan_file during fixture preparation.
Require the XFS and APFS partition extent to end at the verified auxiliary image boundary on OpenBSD.

Prepare the sealed bundle on the coordinator before a reader run.

```sh
lurker-test prepare-reader-seeds --config site.toml --bundle reader-seeds-v1.tar.gz
```

The command checks the archive and each raw image. It stores the compressed bundle in the site fixture cache.
Keep the same bundle for repeat runs. For a planned reader case, the planner records availability and binds the verified bytes to the round.

On the test host, copy the verified seed into a new disposable VeraCrypt fixture with a private case credential.
Keep seed preparation and encryption separate from the product import test.
Open through the installed CLI with no access-mode option. Check the expected two hashes.
Use native mount flags for reader access. Some OpenBSD readers return ENOSYS for statvfs.
A failed writable mount on another filesystem cannot supply reader evidence.
A missing seed blocks only its dependent imports. Never use a previous operator's vault as an input.

## Device identity

Use a new regular file per case. For device cases, create a disposable virtual disk.
Use a loop device on Linux or an image attachment on the Mac.
On BSD, use a disposable test disk with the topology required by the OS profile.
Give the test disk a unique serial or storage UUID. Use two independent disks for RAID1C.
Record the backing file, disk identity, partition identifiers, size, geometry and mount inventory.
Recheck the complete identity immediately before each destructive operation. Refuse a changed, busy, shared or system target.
Never select a disk by its device name alone. Never treat an existing host disk as a default fixture.

Record the medium as file, virtual disk, assigned guest disk or physical sample.
Use a physical sample only with an explicit site assignment by stable identity.
If no safe device exists, block the device case. Continue file cases.
Keep the virtual and physical results distinct. File results cannot fill an empty device row.
Close directory vaults before their backing mounts. Detach only a verified resource owned by this case.
