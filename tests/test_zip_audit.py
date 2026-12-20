from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "zip_audit.py"
sys.path.insert(0, str(ROOT))
from zip_audit import audit_archive  # noqa: E402


class ZipAuditTests(unittest.TestCase):
    def make_zip(self, directory: str, entries: list[tuple[str, bytes]]) -> Path:
        path = Path(directory) / "sample.zip"
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for name, data in entries:
                archive.writestr(name, data)
        return path

    def test_valid_archive_crc_is_checked_without_extraction(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = self.make_zip(temp, [("docs/readme.txt", b"hello"), ("data.json", b"{}")])
            result = audit_archive(path)
            self.assertEqual((result.members, result.checked_members, result.issues), (2, 2, ()))
            self.assertEqual(list(Path(temp).iterdir()), [path])

    def test_rejects_parent_absolute_and_windows_paths(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = self.make_zip(temp, [("../escape.txt", b"x"), ("/root.txt", b"x"), ("C:\\temp\\x", b"x")])
            result = audit_archive(path)
        self.assertTrue(any("parent component" in issue for _, issue in result.issues))
        self.assertTrue(any("absolute member path" in issue for _, issue in result.issues))
        self.assertTrue(any("backslash" in issue for _, issue in result.issues))

    def test_detects_duplicate_and_casefold_collisions(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = self.make_zip(temp, [("a.txt", b"1"), ("a.txt", b"2"), ("A.TXT", b"3")])
            result = audit_archive(path)
        self.assertEqual(sum("collides" in issue for _, issue in result.issues), 2)

    def test_detects_symlink_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "link.zip"
            link = zipfile.ZipInfo("link")
            link.create_system = 3
            link.external_attr = (0o120777 << 16) | 0o777
            with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr(link, b"target")
            result = audit_archive(path)
        self.assertTrue(any("symbolic link" in issue for _, issue in result.issues))

    def test_enforces_declared_size_limits_and_ratio(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = self.make_zip(temp, [("big", b"A" * 4096)])
            result = audit_archive(path, max_member_size=100, max_total_size=200, max_ratio=2)
        messages = " ".join(message for _, message in result.issues)
        self.assertIn("declared uncompressed size exceeds limit", messages)
        self.assertIn("declared member size exceeds limit", messages)
        self.assertIn("compression ratio exceeds limit", messages)
        self.assertEqual(result.checked_members, 0)

    def test_corrupt_payload_is_reported_as_crc_failure(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "corrupt.zip"
            with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
                archive.writestr("note.txt", b"hello")
            path.write_bytes(path.read_bytes().replace(b"hello", b"jello", 1))
            result = audit_archive(path)
        self.assertTrue(any("content or CRC check failed" in message for _, message in result.issues))

    def test_rejects_invalid_limits(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = self.make_zip(temp, [("x", b"x")])
            with self.assertRaises(ValueError):
                audit_archive(path, max_total_size=0)

    def test_non_zip_returns_cli_error_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "bad.zip"
            path.write_text("not a zip", encoding="utf-8")
            result = subprocess.run([sys.executable, str(SCRIPT), str(path)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("cannot inspect", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_cli_success_and_help(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = self.make_zip(temp, [("ok.txt", b"hello")])
            result = subprocess.run([sys.executable, str(SCRIPT), str(path)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1 CRC check(s), 0 issue(s)", result.stdout)
        help_result = subprocess.run([sys.executable, str(SCRIPT), "--help"], capture_output=True, text=True)
        self.assertEqual(help_result.returncode, 0)
        self.assertIn("--max-ratio", help_result.stdout)


if __name__ == "__main__":
    unittest.main()
