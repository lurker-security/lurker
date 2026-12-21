# Encryption cases

The [catalog](../SPECS/CATALOGS/README.md) defines support. The suite checks
the methods in the installed product. A missing requirement for a selected
case stays visible in the report.

| Type | Procedure |
| --- | --- |
| Vault | V01 uses every writable pair in the [vault file table](FILESYSTEMS.md#vault-files). V03 checks read-only import. |
| Directory | V02 uses each supported engine on the [plain formats](FILESYSTEMS.md#directory-encryption). |
| File | E01 to E11 check age, GnuPG and OpenSSL CMS on every host. See [file cases](FILE_CRYPTO.md). |
| Controls | V04 to V10 add applicable refusals, credentials, options, metadata and restart checks. |
| Desktop | S05 to S07, S09, S10 and R06 exercise the interface. S02 and S04 check its helper. |

Use separate private fixtures. A directory case never needs an encrypted
backing vault. Physical disk encryption and experimental filesystem
tests stay disabled. A system permission cannot add them to a run.
