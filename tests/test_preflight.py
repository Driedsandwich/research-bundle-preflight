from __future__ import annotations

import csv
import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from unittest import mock
import zipfile
from pathlib import Path

MODULE_PATH = Path(__file__).parents[1] / "source_or_materials" / "research_bundle_preflight.py"
spec = importlib.util.spec_from_file_location("research_bundle_preflight", MODULE_PATH)
assert spec and spec.loader
preflight = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = preflight
spec.loader.exec_module(preflight)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class PreflightTests(unittest.TestCase):
    def make_manifested_tree(self, root: Path, content: str = "safe text\n") -> Path:
        payload = root / "docs" / "payload.txt"
        payload.parent.mkdir(parents=True)
        payload.write_text(content, encoding="utf-8")
        manifest = root / "PACKAGE_MANIFEST.csv"
        with manifest.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=["relative_path", "size_bytes", "sha256"])
            writer.writeheader()
            writer.writerow(
                {
                    "relative_path": "docs/payload.txt",
                    "size_bytes": payload.stat().st_size,
                    "sha256": sha256(payload),
                }
            )
        return payload

    def zip_tree(self, root: Path, destination: Path) -> None:
        with zipfile.ZipFile(destination, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for path in sorted(root.rglob("*")):
                if path.is_file():
                    archive.write(path, path.relative_to(root).as_posix())

    def test_safe_manifested_zip_passes(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            temp = Path(temp_name)
            source = temp / "source"
            source.mkdir()
            self.make_manifested_tree(source)
            archive = temp / "safe.zip"
            self.zip_tree(source, archive)
            report = preflight.run_scan(archive, None, 2_000_000, False)
            self.assertEqual(report["status"], "PASS")
            self.assertEqual(report["manifest_checks"]["hash_mismatches"], 0)
            self.assertEqual(report["input"]["name"], "safe.zip")
            self.assertNotIn(str(temp), str(report))

    def test_manifested_zip_under_symlinked_temp_root_passes(self) -> None:
        with tempfile.TemporaryDirectory() as outer_name:
            outer = Path(outer_name)
            real_temp = outer / "real-temp"
            real_temp.mkdir()
            linked_temp = outer / "linked-temp"
            try:
                linked_temp.symlink_to(real_temp, target_is_directory=True)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"Directory symlink unavailable: {exc}")

            source = outer / "source"
            source.mkdir()
            self.make_manifested_tree(source)
            archive = outer / "safe-via-symlinked-temp-root.zip"
            self.zip_tree(source, archive)

            with mock.patch.object(tempfile, "tempdir", str(linked_temp)):
                report = preflight.run_scan(archive, None, 2_000_000, False)

            self.assertEqual(report["status"], "PASS")
            self.assertTrue(report["manifest_checks"]["performed"])
            self.assertEqual(report["manifest_checks"]["rows_checked"], 1)
            self.assertEqual(report["manifest_checks"]["hash_mismatches"], 0)
            self.assertFalse(any(item["code"] == "MANIFEST_PARSE_ERROR" for item in report["findings"]))

    def test_json_manifest_passes(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            root = Path(temp_name) / "source"
            root.mkdir()
            payload = root / "payload.txt"
            payload.write_text("safe json manifest\n", encoding="utf-8")
            manifest = {
                "files": [
                    {
                        "relative_path": "payload.txt",
                        "size_bytes": payload.stat().st_size,
                        "sha256": sha256(payload),
                    }
                ]
            }
            (root / "PACKAGE_MANIFEST.json").write_text(json.dumps(manifest), encoding="utf-8")
            report = preflight.run_scan(root, None, 2_000_000, False)
            self.assertEqual(report["status"], "PASS")
            self.assertEqual(report["manifest_checks"]["rows_checked"], 1)

    def test_traversal_member_fails_without_extraction(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            archive = Path(temp_name) / "traversal.zip"
            with zipfile.ZipFile(archive, "w") as handle:
                handle.writestr("../escape.txt", "blocked")
            report = preflight.run_scan(archive, None, 2_000_000, False)
            self.assertEqual(report["status"], "FAIL")
            self.assertTrue(any(item["code"] == "UNSAFE_ARCHIVE_PATH" for item in report["findings"]))

    def test_oversized_archive_is_refused_before_unpacking(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            archive = Path(temp_name) / "large.zip"
            with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as handle:
                handle.writestr("zeros.bin", b"\0" * 5_000_000)
            with (
                mock.patch.object(zipfile.ZipFile, "testzip") as crc,
                mock.patch.object(zipfile.ZipFile, "open") as member,
            ):
                report = preflight.run_scan(archive, None, 2_000_000, False, max_unpacked_bytes=4_999_999)
            crc.assert_not_called()
            member.assert_not_called()
            self.assertEqual(report["status"], "FAIL")
            self.assertEqual([f["code"] for f in report["findings"]], ["ARCHIVE_TOO_LARGE"])
            allowed = preflight.run_scan(archive, None, 2_000_000, False, max_unpacked_bytes=5_000_000)
            self.assertEqual(allowed["status"], "PASS")

    def test_too_many_members_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            archive = Path(temp_name) / "many.zip"
            with zipfile.ZipFile(archive, "w") as handle:
                for index in range(4):
                    handle.writestr(f"{index}.txt", "x")
            with mock.patch.object(preflight, "MAX_ARCHIVE_MEMBERS", 3):
                report = preflight.run_scan(archive, None, 2_000_000, False)
            self.assertEqual([f["code"] for f in report["findings"]], ["ARCHIVE_TOO_LARGE"])

    def test_bad_manifest_size_is_reported_without_its_value(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            root = Path(temp_name)
            (root / "a.txt").write_text("x", encoding="utf-8")
            (root / "PACKAGE_MANIFEST.json").write_text(
                json.dumps([{"path": "a.txt", "size": "misplaced value"}]), encoding="utf-8"
            )
            report = preflight.run_scan(root, None, 2_000_000, False)
            self.assertEqual(report["manifest_checks"]["malformed_rows"], 1)
            self.assertNotIn("misplaced", json.dumps(report))

    def test_secret_pattern_fails_and_redacts(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            root = Path(temp_name) / "source"
            root.mkdir()
            token = "sk-" + "proj-" + "ABCDEFGHIJKLMNOPQRSTUVWX"
            self.make_manifested_tree(root, f"token={token}\n")
            report = preflight.run_scan(root, None, 2_000_000, False)
            self.assertEqual(report["status"], "FAIL")
            serialized = str(report)
            self.assertNotIn(token, serialized)
            self.assertTrue(any(item["code"] == "OPENAI_STYLE_TOKEN" for item in report["findings"]))

    def test_local_path_is_nonblocking_finding(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            root = Path(temp_name) / "source"
            root.mkdir()
            self.make_manifested_tree(root, "artifact=/mnt" + "/data/private/result.json\n")
            report = preflight.run_scan(root, None, 2_000_000, False)
            self.assertEqual(report["status"], "PASS_WITH_FINDINGS")
            self.assertTrue(any(item["code"] == "CONTAINER_DATA_PATH" for item in report["findings"]))

    def test_manifest_hash_mismatch_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            root = Path(temp_name) / "source"
            root.mkdir()
            payload = self.make_manifested_tree(root)
            payload.write_text("changed after manifest\n", encoding="utf-8")
            report = preflight.run_scan(root, None, 2_000_000, False)
            self.assertEqual(report["status"], "FAIL")
            self.assertEqual(report["manifest_checks"]["hash_mismatches"], 1)

    def test_manifest_parse_error_does_not_disclose_absolute_path(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            root = Path(temp_name) / "source"
            root.mkdir()
            (root / "PACKAGE_MANIFEST.json").write_text("{not-json", encoding="utf-8")
            report = preflight.run_scan(root, None, 2_000_000, False)
            self.assertEqual(report["status"], "FAIL")
            serialized = json.dumps(report)
            self.assertNotIn(temp_name, serialized)
            self.assertTrue(any(item["code"] == "MANIFEST_PARSE_ERROR" for item in report["findings"]))

    def test_duplicate_manifest_path_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            root = Path(temp_name) / "source"
            root.mkdir()
            payload = root / "payload.txt"
            payload.write_text("safe\n", encoding="utf-8")
            with (root / "PACKAGE_MANIFEST.csv").open("w", encoding="utf-8", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=["relative_path", "size_bytes", "sha256"])
                writer.writeheader()
                row = {"relative_path": "payload.txt", "size_bytes": payload.stat().st_size, "sha256": sha256(payload)}
                writer.writerow(row)
                writer.writerow(row)
            report = preflight.run_scan(root, None, 2_000_000, False)
            self.assertEqual(report["status"], "FAIL")
            self.assertTrue(any(item["code"] == "DUPLICATE_MANIFEST_PATH" for item in report["findings"]))

    def test_directory_symlink_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            temp = Path(temp_name)
            root = temp / "source"
            root.mkdir()
            outside = temp / "outside.txt"
            outside.write_text("outside\n", encoding="utf-8")
            (root / "linked.txt").symlink_to(outside)
            report = preflight.run_scan(root, None, 2_000_000, False)
            self.assertEqual(report["status"], "FAIL")
            self.assertTrue(any(item["code"] == "DIRECTORY_SYMLINK" for item in report["findings"]))
            self.assertNotIn(str(outside), json.dumps(report))


if __name__ == "__main__":
    unittest.main()
