from __future__ import annotations

import bz2
import csv
import gzip
import hashlib
import importlib.util
import io
import json
import lzma
import os
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile
import zlib
from pathlib import Path

MODULE_PATH = Path(__file__).parents[1] / "source_or_materials" / "research_bundle_preflight.py"
spec = importlib.util.spec_from_file_location("research_bundle_preflight", MODULE_PATH)
assert spec and spec.loader
preflight = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = preflight
spec.loader.exec_module(preflight)


FAKE_KEY = "AK" + "IA" + "FAKE0FAKE0FAKE00"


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
            allowed = preflight.run_scan(archive, None, None, False, max_unpacked_bytes=5_000_000)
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

    def scan_tree(self, files: dict[str, bytes], max_text_bytes: int | None = None, strict: bool = False) -> dict:
        with tempfile.TemporaryDirectory() as temp_name:
            for name, data in files.items():
                path = Path(temp_name, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            return preflight.run_scan(Path(temp_name), None, max_text_bytes, strict)

    def scan_zip(self, data: bytes) -> dict:
        with tempfile.TemporaryDirectory() as temp_name:
            archive = Path(temp_name) / "in.zip"
            archive.write_bytes(data)
            return preflight.run_scan(archive, None, None, False)

    def zip_bytes(self, members: dict[str, str], comment: bytes = b"") -> bytes:
        with tempfile.TemporaryDirectory() as temp_name:
            path = Path(temp_name) / "in.zip"
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
                for name, text in members.items():
                    archive.writestr(name, text)
                archive.comment = comment
            return path.read_bytes()

    def assertUninspected(self, report: dict, *paths: str) -> None:
        self.assertEqual(report["status"], "INCOMPLETE")
        self.assertEqual([item["path"] for item in report["uninspected"]], list(paths))

    def test_file_over_an_explicit_limit_is_listed_with_its_size(self) -> None:
        report = self.scan_tree({"big.txt": b"safe\n" * 10, "ok.txt": b"ok\n"}, 49)
        self.assertUninspected(report, "big.txt")
        self.assertEqual(report["uninspected"][0]["size_bytes"], 50)

    def test_pipes_and_empty_folders_do_not_pass(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            self.assertUninspected(preflight.run_scan(Path(temp_name), None, None, False), ".")
            if hasattr(os, "mkfifo"):
                os.mkfifo(Path(temp_name) / "pipe")
                self.assertUninspected(preflight.run_scan(Path(temp_name), None, None, False), "pipe")

    @unittest.skipIf(not hasattr(os, "geteuid") or os.geteuid() == 0, "root can read everything")
    def test_unreadable_files_and_folders_do_not_pass(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            hidden = Path(temp_name) / "hidden"
            hidden.mkdir()
            locked = Path(temp_name) / "locked"
            locked.write_text("x", encoding="utf-8")
            locked.chmod(0)
            hidden.chmod(0)
            try:
                report = preflight.run_scan(Path(temp_name), None, None, False)
            finally:
                hidden.chmod(0o700)
            self.assertUninspected(report, "hidden", "locked")

    def test_secret_beside_japanese_text_is_found(self) -> None:
        for text in (f"鍵は{FAKE_KEY}\n", f"{FAKE_KEY}です\n"):
            self.assertEqual(self.scan_tree({"a.txt": text.encode()})["status"], "FAIL")

    def test_secret_used_as_a_name_is_found_and_not_printed(self) -> None:
        report = self.scan_tree({f"{FAKE_KEY}.txt": b"ok\n"})
        self.assertEqual(report["status"], "FAIL")
        self.assertNotIn(FAKE_KEY, json.dumps(report))

    def test_zip_parts_outside_its_members_are_not_ignored(self) -> None:
        ok = {"b/ok.txt": "ok\n"}
        for data in (
            self.zip_bytes(ok, comment=FAKE_KEY.encode()),
            self.zip_bytes(ok | {"__MACOSX/a.txt": FAKE_KEY}),
            self.zip_bytes({"./a.txt": FAKE_KEY, "a.txt": "ok\n"}),
        ):
            self.assertEqual(self.scan_zip(data)["status"], "FAIL")
        plain = self.zip_bytes(ok)
        for data in (b"prefix" + plain, plain + b"tail", self.zip_bytes({"a": "x" * 99}).split(b"PK\x01\x02")[0] + plain):
            self.assertUninspected(self.scan_zip(data), "in.zip")
        self.assertUninspected(self.scan_zip(self.zip_bytes(ok | {"dirX": "x" * 99}).replace(b"dirX", b"dir/")), "dir/")

    def test_ordinary_zip_layouts_have_no_unlisted_bytes(self) -> None:
        class Pipe:
            def __init__(self) -> None:
                self.data = b""

            def write(self, data: bytes) -> int:
                self.data += data
                return len(data)

            def flush(self) -> None:
                pass

        for method in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            for zip64 in (False, True):
                pipe = Pipe()
                with zipfile.ZipFile(pipe, "w", method) as archive:
                    for name in ("a.txt", "b.txt"):
                        with archive.open(name, "w", force_zip64=zip64) as member:
                            member.write(b"ok\n")
                self.assertEqual(self.scan_zip(pipe.data)["status"], "PASS")

    def test_secret_is_found_wherever_a_window_ends(self) -> None:
        with mock.patch.multiple(preflight, WINDOW_CHARS=128, OVERLAP_CHARS=64):
            for offset in range(400):
                text = "a\r\n" * (offset // 3) + " " * (offset % 3) + FAKE_KEY + "\n" + "z\n" * 200
                report = self.scan_tree({"a.txt": text.encode()})
                self.assertEqual([item["line"] for item in report["findings"]], [offset // 3 + 1])

    def test_large_file_is_read_to_its_end(self) -> None:
        report = self.scan_tree({"big.txt": b"abcdefghi\n" * 300_000 + FAKE_KEY.encode()})
        self.assertEqual([(item["code"], item["line"]) for item in report["findings"]], [("AWS_ACCESS_KEY", 300_001)])

    def test_other_encodings_and_binary_files_are_searched(self) -> None:
        key = FAKE_KEY.encode()
        for data in (b"\0\0" + key, FAKE_KEY.encode("utf-16"), FAKE_KEY.encode("utf-16-be"), FAKE_KEY.encode("utf-32"),
                     "鍵ア".encode("cp932") + key, "鍵".encode("iso2022_jp") + key):
            report = self.scan_tree({"a": data})
            self.assertEqual([item["code"] for item in report["findings"]], ["AWS_ACCESS_KEY"])

    def test_packed_files_are_opened(self) -> None:
        text = (FAKE_KEY + "\n").encode() * 3
        inner = self.zip_bytes({"a.txt": text.decode()})
        tar = io.BytesIO()
        with tarfile.open(fileobj=tar, mode="w") as archive:
            member = tarfile.TarInfo("in.zip")
            member.size = len(inner)
            archive.addfile(member, io.BytesIO(inner))
        packed = {
            "a.zip": self.zip_bytes({"a.txt": text.decode()}), "a.tar.gz": gzip.compress(tar.getvalue()),
            "a.bz2": bz2.compress(text), "a.xz": lzma.compress(text), "object": zlib.compress(text),
        }
        for name, data in packed.items():
            self.assertNotIn(FAKE_KEY.encode(), data)
            report = self.scan_tree({name: data})
            self.assertEqual({item["code"] for item in report["findings"]}, {"AWS_ACCESS_KEY"}, name)
            self.assertTrue(all(item["path"].startswith(name + "!/") for item in report["findings"]))

    def test_packed_files_that_cannot_be_opened_do_not_pass(self) -> None:
        for data in (b"7z\xbc\xaf\x27\x1c\0", b"%PDF-1.4\n", gzip.compress(b"safe" * 99)[:-9]):
            self.assertUninspected(self.scan_tree({"a": data}), "a")
        deep = b"safe"
        for _ in range(7):
            deep = gzip.compress(deep)
        self.assertEqual(self.scan_tree({"a": deep})["status"], "INCOMPLETE")

    def test_nested_unpacking_is_limited(self) -> None:
        with tempfile.TemporaryDirectory() as temp_name:
            Path(temp_name, "zeros.gz").write_bytes(gzip.compress(b"\0" * 5_000_000))
            report = preflight.run_scan(Path(temp_name), None, None, False, max_unpacked_bytes=4_999_999)
            self.assertUninspected(report, "zeros.gz")
            self.assertEqual(preflight.run_scan(Path(temp_name), None, None, False)["status"], "PASS")

    def test_strict_emails_says_that_binary_files_were_not_searched(self) -> None:
        self.assertEqual(self.scan_tree({"a.bin": b"\0"})["status"], "PASS")
        self.assertUninspected(self.scan_tree({"a.bin": b"\0"}, strict=True), "a.bin")


if __name__ == "__main__":
    unittest.main()
