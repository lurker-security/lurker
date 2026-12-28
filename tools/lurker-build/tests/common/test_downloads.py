import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import call, patch
from urllib.error import HTTPError

from lurker_build.common.downloads import extract_sdk, fetch_pinned, https_bytes, verify_sdk


class DownloadTests(unittest.TestCase):
    def test_only_fixed_in_tree_source_links_can_be_materialized(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "source.tar.gz"
            with tarfile.open(archive, "w:gz") as output:
                member = tarfile.TarInfo("source/README.md")
                member.size = 6
                output.addfile(member, io.BytesIO(b"notice"))
                member = tarfile.TarInfo("source/component/README.md")
                member.type, member.linkname = tarfile.SYMTYPE, "../README.md"
                output.addfile(member)
            with self.assertRaisesRegex(ValueError, "link or special"):
                extract_sdk(archive, root / "rejected", root="source")
            extract_sdk(archive, root / "accepted", root="source", source_links={"component/README.md": "../README.md"})
            copied = root / "accepted/component/README.md"
            self.assertEqual(copied.read_bytes(), b"notice")
            self.assertFalse(copied.is_symlink())

    def test_rate_limit_respects_retry_after_and_still_verifies_the_archive(self):
        url = "https://example.invalid/sdk"
        digest = hashlib.sha256(b"expected").hexdigest()
        with tempfile.TemporaryDirectory() as directory, patch("urllib.request.build_opener") as network, \
                patch("time.sleep") as sleep, patch("random.uniform", return_value=2):
            network.return_value.open.side_effect = [
                HTTPError(url, 429, "slow down", {"Retry-After": "23"}, None), io.BytesIO(b"changed")]
            with self.assertRaisesRegex(ValueError, "digest or size mismatch"):
                fetch_pinned({"sha256": digest, "url": url}, directory)
            sleep.assert_called_once_with(25)
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_download_retries_are_bounded_and_only_for_rate_limits(self):
        url = "https://example.invalid/sdk"
        for code, attempts in ((404, 1), (503, 1), (429, 8)):
            with tempfile.TemporaryDirectory() as directory, patch("urllib.request.build_opener") as network, \
                    patch("time.sleep") as sleep, patch("random.uniform", side_effect=lambda low, high: high):
                network.return_value.open.side_effect = HTTPError(url, code, "failed", {}, None)
                with self.assertRaises(HTTPError):
                    fetch_pinned({"sha256": "a" * 64, "url": url}, directory)
                self.assertEqual(network.return_value.open.call_count, attempts)
                waits = [15, 45, 120, 300, 300, 300, 300] if code == 429 else []
                self.assertEqual(sleep.call_args_list, [call(delay) for delay in waits])
                self.assertEqual(list(Path(directory).iterdir()), [])

    def test_retry_after_accepts_long_delays_and_http_dates(self):
        url = "https://example.invalid/sdk"
        record = {"sha256": hashlib.sha256(b"sdk").hexdigest(), "url": url}
        for hint, delay in (("600", 600), ("Thu, 01 Jan 1970 00:10:00 GMT", 500),
                            ("invalid", 10), ("Thu, 01 Jan 1970 00:00:00 GMT", 10)):
            with self.subTest(hint=hint), tempfile.TemporaryDirectory() as directory, \
                    patch("urllib.request.build_opener") as network, patch("time.sleep") as sleep, \
                    patch("time.time", return_value=100), patch("random.uniform", return_value=0):
                network.return_value.open.side_effect = [
                    HTTPError(url, 429, "slow down", {"Retry-After": hint}, None), io.BytesIO(b"sdk")]
                self.assertEqual(fetch_pinned(record, directory).read_bytes(), b"sdk")
                sleep.assert_called_once_with(delay)

    def test_retries_share_one_deadline_and_never_shorten_retry_after(self):
        url = "https://example.invalid/sdk"
        with tempfile.TemporaryDirectory() as directory, patch("urllib.request.build_opener") as network, \
                patch("time.monotonic", return_value=0) as clock, patch("time.sleep") as sleep:
            sleep.side_effect = lambda delay: setattr(clock, "return_value", clock.return_value + delay)
            network.return_value.open.side_effect = [
                HTTPError(url, 429, "slow down", {"Retry-After": hint}, None) for hint in ("1770", "31")]
            with self.assertRaises(HTTPError):
                fetch_pinned({"sha256": "a" * 64, "url": url}, directory)
            sleep.assert_called_once_with(1770)
            self.assertEqual(network.return_value.open.call_args_list, [call(url, timeout=60), call(url, timeout=30)])
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_late_response_is_not_cached(self):
        url = "https://example.invalid/sdk"
        with tempfile.TemporaryDirectory() as directory, patch("urllib.request.build_opener") as network, \
                patch("time.monotonic", side_effect=[0, 0, 1800]):
            network.return_value.open.return_value = io.BytesIO(b"sdk")
            with self.assertRaisesRegex(TimeoutError, "deadline"):
                fetch_pinned({"sha256": hashlib.sha256(b"sdk").hexdigest(), "url": url}, directory)
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_cache_bytes_are_checked_before_reuse(self):
        with tempfile.TemporaryDirectory() as directory:
            digest = hashlib.sha256(b"expected").hexdigest()
            path = Path(directory) / digest
            path.write_bytes(b"expected")
            with patch("urllib.request.build_opener") as network:
                self.assertEqual(fetch_pinned({"sha256": digest, "url": "https://example.invalid/sdk"}, directory), path)
                network.assert_not_called()
            path.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "digest mismatch"):
                fetch_pinned({"sha256": digest}, directory)

    def test_retained_sdk_requires_exact_allowed_links(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "source.tar.gz"
            with tarfile.open(archive, "w:gz") as output:
                notice = tarfile.TarInfo("sdk/legal/java.base/LICENSE")
                notice.size = 6
                output.addfile(notice, io.BytesIO(b"notice"))
                link = tarfile.TarInfo("sdk/legal/jdk.net/LICENSE")
                link.type, link.linkname = tarfile.SYMTYPE, "../java.base/LICENSE"
                output.addfile(link)
            destination = root / "installed"
            links = {"legal/jdk.net/LICENSE": "../java.base/LICENSE"}
            extract_sdk(archive, destination, root="sdk", source_links=links, preserve_links=True)
            verify_sdk(archive, destination, root="sdk", source_links=links)
            installed = destination / "legal/jdk.net/LICENSE"
            self.assertEqual(str(installed.readlink()), "../java.base/LICENSE")
            with self.assertRaisesRegex(ValueError, "link or special"):
                verify_sdk(archive, destination, root="sdk")
            installed.unlink()
            installed.write_bytes(b"notice")
            with self.assertRaisesRegex(ValueError, "differs"):
                verify_sdk(archive, destination, root="sdk", source_links=links)

    def test_cleartext_metadata_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            https_bytes("http://example.invalid/sdk")

    def test_archive_cannot_escape_or_create_links(self):
        for name, kind in (("../outside", tarfile.REGTYPE), ("go/link", tarfile.SYMTYPE),
                           ("/go/outside", tarfile.REGTYPE)):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                archive = Path(directory) / "sdk.tar.gz"
                with tarfile.open(archive, "w:gz") as output:
                    member = tarfile.TarInfo(name)
                    member.type = kind
                    member.linkname = "/etc/passwd"
                    output.addfile(member, io.BytesIO())
                with self.assertRaises(ValueError):
                    extract_sdk(archive, Path(directory) / "sdk")
                self.assertFalse((Path(directory) / "sdk").exists())

    def test_regular_executable_is_published_after_extraction(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "sdk.tar.gz"
            with tarfile.open(archive, "w:gz") as output:
                member = tarfile.TarInfo("go/bin/go")
                member.size, member.mode = 3, 0o755
                output.addfile(member, io.BytesIO(b"sdk"))
            destination = Path(directory) / "sdk"
            extract_sdk(archive, destination)
            self.assertEqual(destination.stat().st_mode & 0o777, 0o700)
            self.assertEqual((destination / "bin/go").read_bytes(), b"sdk")
            self.assertEqual((destination / "bin/go").stat().st_mode & 0o777, 0o755)
            verify_sdk(archive, destination)
            (destination / "bin/go").write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "differs"):
                verify_sdk(archive, destination)


if __name__ == "__main__":
    unittest.main()
