#!/usr/bin/env python3
"""Preflight a research handoff bundle before external publication.

The tool uses only Python's standard library. It checks ZIP structure, optional
manifest integrity, and a deliberately small set of high-signal privacy/secret
patterns. It does not replace malware scanning, legal review, or a full secret
scanner.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import shutil
import stat
import sys
import tempfile
import zipfile
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Iterator, Sequence

TOOL_NAME = "research-bundle-preflight"
REPORT_SCHEMA = "research-bundle-preflight-report-v1"
DEFAULT_MAX_TEXT_BYTES = 2_000_000
DEFAULT_MAX_UNPACKED_BYTES = 4 * 1024**3
MAX_ARCHIVE_MEMBERS = 100_000
TEXT_SUFFIXES = {
    ".cfg", ".conf", ".csv", ".env", ".ini", ".json", ".jsonl", ".log",
    ".md", ".py", ".rst", ".sh", ".toml", ".tsv", ".txt", ".yaml", ".yml",
}


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    path: str
    line: int | None
    message: str
    fingerprint: str | None = None
    redacted_preview: str | None = None


@dataclass
class ArchiveChecks:
    performed: bool = False
    crc_ok: bool | None = None
    unsafe_paths: int = 0
    duplicate_names: int = 0
    symlink_entries: int = 0
    encrypted_entries: int = 0
    member_count: int = 0


@dataclass
class ManifestChecks:
    performed: bool = False
    manifest_path: str | None = None
    rows_checked: int = 0
    missing_files: int = 0
    size_mismatches: int = 0
    hash_mismatches: int = 0
    malformed_rows: int = 0


SECRET_PATTERNS: Sequence[tuple[str, str, re.Pattern[str]]] = (
    (
        "OPENAI_STYLE_TOKEN",
        "HIGH",
        re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b"),
    ),
    (
        "GITHUB_TOKEN",
        "HIGH",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    ("AWS_ACCESS_KEY", "HIGH", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("SLACK_TOKEN", "HIGH", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    (
        "PRIVATE_KEY_HEADER",
        "HIGH",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ),
)

LOCAL_PATH_PATTERNS: Sequence[tuple[str, str, re.Pattern[str]]] = (
    ("CONTAINER_DATA_PATH", "MEDIUM", re.compile(r"(?<![A-Za-z0-9_])/mnt" + r"/data(?:/|\b)")),
    ("POSIX_HOME_PATH", "MEDIUM", re.compile(r"(?<![A-Za-z0-9_])/(?:home|Users)/[^/\s]+/")),
    ("WINDOWS_USER_PATH", "MEDIUM", re.compile(r"\b[A-Za-z]:\\Users\\[^\\\s]+\\")),
)

EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def normalized_zip_name(name: str) -> str:
    return name.replace("\\", "/")


def unsafe_archive_path(name: str) -> bool:
    normalized = normalized_zip_name(name)
    if not normalized or normalized.startswith("/"):
        return True
    if re.match(r"^[A-Za-z]:/", normalized):
        return True
    parts = PurePosixPath(normalized).parts
    return any(part == ".." for part in parts)


def zip_entry_is_symlink(info: zipfile.ZipInfo) -> bool:
    mode = (info.external_attr >> 16) & 0xFFFF
    return stat.S_ISLNK(mode)


def redact_preview(value: str) -> str:
    # Keep the report useful without revealing any substring of a suspected value.
    del value
    return "<redacted>"


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:16]


def find_common_root(root: Path) -> Path:
    children = [p for p in root.iterdir() if p.name not in {".DS_Store", "__MACOSX"}]
    if len(children) == 1 and children[0].is_dir():
        return children[0]
    return root


def safe_extract_zip(
    source: Path, destination: Path, max_unpacked_bytes: int = DEFAULT_MAX_UNPACKED_BYTES
) -> tuple[ArchiveChecks, list[Finding]]:
    checks = ArchiveChecks(performed=True)
    findings: list[Finding] = []
    seen: set[str] = set()

    with zipfile.ZipFile(source) as archive:
        infos = archive.infolist()
        checks.member_count = len(infos)
        # Decided from the directory, before any member is decompressed. zipfile never
        # yields more than the declared size, so an understated size fails the CRC check.
        unpacked = sum(info.file_size for info in infos)
        limit = min(max_unpacked_bytes, shutil.disk_usage(destination).free)
        if unpacked > limit or len(infos) > MAX_ARCHIVE_MEMBERS:
            findings.append(
                Finding(
                    code="ARCHIVE_TOO_LARGE",
                    severity="HIGH",
                    path=source.name,
                    line=None,
                    message=(
                        f"Archive was not inspected: {len(infos)} members, {unpacked} bytes unpacked; "
                        f"the limits are {MAX_ARCHIVE_MEMBERS} members and {limit} bytes "
                        "(--max-unpacked-bytes, or free temporary space if that is smaller)."
                    ),
                )
            )
            return checks, findings
        for info in infos:
            name = normalized_zip_name(info.filename)
            if unsafe_archive_path(name):
                checks.unsafe_paths += 1
                findings.append(
                    Finding(
                        code="UNSAFE_ARCHIVE_PATH",
                        severity="HIGH",
                        path=name,
                        line=None,
                        message="Archive member is absolute or traverses outside the extraction root.",
                    )
                )
            if name in seen:
                checks.duplicate_names += 1
                findings.append(
                    Finding(
                        code="DUPLICATE_ARCHIVE_NAME",
                        severity="HIGH",
                        path=name,
                        line=None,
                        message="Archive contains a duplicate member name.",
                    )
                )
            seen.add(name)
            if zip_entry_is_symlink(info):
                checks.symlink_entries += 1
                findings.append(
                    Finding(
                        code="ARCHIVE_SYMLINK",
                        severity="HIGH",
                        path=name,
                        line=None,
                        message="Archive contains a symbolic-link entry.",
                    )
                )
            if info.flag_bits & 0x1:
                checks.encrypted_entries += 1
                findings.append(
                    Finding(
                        code="ENCRYPTED_ARCHIVE_ENTRY",
                        severity="HIGH",
                        path=name,
                        line=None,
                        message="Archive contains an encrypted entry that cannot be audited reliably.",
                    )
                )

        if checks.encrypted_entries:
            # testzip() can raise before a structured encrypted-entry finding is returned.
            checks.crc_ok = None
        else:
            first_bad = archive.testzip()
            checks.crc_ok = first_bad is None
            if first_bad is not None:
                findings.append(
                    Finding(
                        code="ZIP_CRC_FAILURE",
                        severity="HIGH",
                        path=normalized_zip_name(first_bad),
                        line=None,
                        message="ZIP CRC verification failed.",
                    )
                )

        if any((checks.unsafe_paths, checks.duplicate_names, checks.symlink_entries, checks.encrypted_entries)) or checks.crc_ok is False:
            return checks, findings

        for info in infos:
            name = normalized_zip_name(info.filename)
            target = destination.joinpath(*PurePosixPath(name).parts)
            target_parent = target.parent.resolve()
            destination_resolved = destination.resolve()
            if destination_resolved != target_parent and destination_resolved not in target_parent.parents:
                raise RuntimeError(f"Unsafe extraction target after normalization: {name}")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info, "r") as src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst)

    return checks, findings


def is_probably_text(path: Path, max_bytes: int) -> bool:
    try:
        size = path.stat().st_size
    except OSError:
        return False
    if size > max_bytes:
        return False
    if path.suffix.lower() in TEXT_SUFFIXES:
        return True
    try:
        sample = path.read_bytes()[:4096]
    except OSError:
        return False
    return b"\x00" not in sample


def iter_files(root: Path) -> Iterator[Path]:
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            yield path


def scan_text_file(path: Path, display_path: str, strict_emails: bool) -> list[Finding]:
    findings: list[Finding] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return [
            Finding(
                code="TEXT_READ_ERROR",
                severity="LOW",
                path=display_path,
                line=None,
                message="Could not read candidate text file.",
            )
        ]

    for line_no, line in enumerate(text.splitlines(), start=1):
        for code, severity, pattern in (*SECRET_PATTERNS, *LOCAL_PATH_PATTERNS):
            for match in pattern.finditer(line):
                value = match.group(0)
                findings.append(
                    Finding(
                        code=code,
                        severity=severity,
                        path=display_path,
                        line=line_no,
                        message="Potential secret or environment-specific path detected.",
                        fingerprint=fingerprint(value),
                        redacted_preview=redact_preview(value),
                    )
                )
        if strict_emails:
            for match in EMAIL_PATTERN.finditer(line):
                value = match.group(0)
                findings.append(
                    Finding(
                        code="EMAIL_ADDRESS",
                        severity="MEDIUM",
                        path=display_path,
                        line=line_no,
                        message="Email address detected under --strict-emails.",
                        fingerprint=fingerprint(value),
                        redacted_preview=redact_preview(value),
                    )
                )
    return findings


def parse_nullable_int(value: Any) -> int | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() in {"null", "none", "n/a"}:
        return None
    try:
        return int(text)
    except ValueError:
        raise ValueError("size field is not an integer") from None


def parse_nullable_sha(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip().lower()
    if not text or text in {"null", "none", "n/a"}:
        return None
    if not re.fullmatch(r"[0-9a-f]{64}", text):
        raise ValueError("SHA-256 field is not 64 hexadecimal characters")
    return text


def normalize_manifest_rows(manifest_path: Path) -> list[dict[str, Any]]:
    if manifest_path.suffix.lower() == ".csv":
        with manifest_path.open("r", encoding="utf-8-sig", newline="") as handle:
            return list(csv.DictReader(handle))
    if manifest_path.suffix.lower() == ".json":
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("files"), list):
            return list(data["files"])
        if isinstance(data, list):
            return list(data)
        raise ValueError("JSON manifest must be a list or an object with a 'files' list")
    raise ValueError("Manifest must be CSV or JSON")


def get_first(row: dict[str, Any], names: Iterable[str]) -> Any:
    for name in names:
        if name in row:
            return row[name]
    return None


def validate_manifest(root: Path, manifest_path: Path) -> tuple[ManifestChecks, list[Finding]]:
    checks = ManifestChecks(performed=True, manifest_path=manifest_path.relative_to(root.resolve()).as_posix())
    findings: list[Finding] = []
    rows = normalize_manifest_rows(manifest_path)
    root_resolved = root.resolve()
    seen_paths: set[str] = set()

    for row_number, row in enumerate(rows, start=2):
        checks.rows_checked += 1
        try:
            relative = str(get_first(row, ("relative_path", "path", "file", "name")) or "").strip().replace("\\", "/")
            if not relative or unsafe_archive_path(relative):
                raise ValueError("missing or unsafe relative path")
            expected_size = parse_nullable_int(get_first(row, ("size_bytes", "size")))
            expected_sha = parse_nullable_sha(get_first(row, ("sha256", "sha256sum", "hash")))
        except (TypeError, ValueError) as exc:
            checks.malformed_rows += 1
            findings.append(
                Finding(
                    code="MALFORMED_MANIFEST_ROW",
                    severity="HIGH",
                    path=checks.manifest_path or manifest_path.name,
                    line=row_number,
                    message=str(exc),
                )
            )
            continue

        if relative in seen_paths:
            findings.append(
                Finding(
                    code="DUPLICATE_MANIFEST_PATH",
                    severity="HIGH",
                    path=relative,
                    line=row_number,
                    message="Manifest contains the same relative path more than once.",
                )
            )
            continue
        seen_paths.add(relative)

        target = root.joinpath(*PurePosixPath(relative).parts)
        target_resolved = target.resolve(strict=False)
        if target_resolved != root_resolved and root_resolved not in target_resolved.parents:
            findings.append(
                Finding(
                    code="MANIFEST_PATH_ESCAPE",
                    severity="HIGH",
                    path=relative,
                    line=row_number,
                    message="Manifest target resolves outside the scan root.",
                )
            )
            continue
        if target.is_symlink():
            findings.append(
                Finding(
                    code="MANIFEST_SYMLINK_TARGET",
                    severity="HIGH",
                    path=relative,
                    line=row_number,
                    message="Manifest target is a symbolic link.",
                )
            )
            continue
        if not target.is_file():
            checks.missing_files += 1
            findings.append(
                Finding(
                    code="MANIFEST_FILE_MISSING",
                    severity="HIGH",
                    path=relative,
                    line=row_number,
                    message="Manifest entry does not resolve to a regular file.",
                )
            )
            continue
        if expected_size is not None and target.stat().st_size != expected_size:
            checks.size_mismatches += 1
            findings.append(
                Finding(
                    code="MANIFEST_SIZE_MISMATCH",
                    severity="HIGH",
                    path=relative,
                    line=row_number,
                    message=f"Expected {expected_size} bytes; found {target.stat().st_size}.",
                )
            )
        if expected_sha is not None:
            actual_sha = sha256_file(target)
            if actual_sha != expected_sha:
                checks.hash_mismatches += 1
                findings.append(
                    Finding(
                        code="MANIFEST_HASH_MISMATCH",
                        severity="HIGH",
                        path=relative,
                        line=row_number,
                        message="SHA-256 does not match the manifest.",
                        fingerprint=actual_sha[:16],
                    )
                )

    return checks, findings


def discover_manifest(root: Path, requested: str | None) -> Path | None:
    root_resolved = root.resolve()
    if requested:
        candidate = Path(requested)
        if not candidate.is_absolute():
            candidate = root_resolved / candidate
        candidate = candidate.resolve()
        if candidate != root_resolved and root_resolved not in candidate.parents:
            raise ValueError("Manifest path must remain inside the scan root")
        return candidate
    for name in ("PACKAGE_MANIFEST.csv", "PACKAGE_MANIFEST.json"):
        candidate = root_resolved / name
        if candidate.is_file():
            return candidate
    return None


def status_from_findings(findings: Sequence[Finding]) -> str:
    severities = {finding.severity for finding in findings}
    if "HIGH" in severities:
        return "FAIL"
    if severities:
        return "PASS_WITH_FINDINGS"
    return "PASS"


def build_report(
    input_path: Path,
    scan_root: Path,
    archive_checks: ArchiveChecks,
    manifest_checks: ManifestChecks,
    findings: Sequence[Finding],
    scanned_files: int,
    scanned_text_files: int,
) -> dict[str, Any]:
    counts: dict[str, int] = {}
    for item in findings:
        counts[item.severity] = counts.get(item.severity, 0) + 1
    return {
        "schema": REPORT_SCHEMA,
        "tool": TOOL_NAME,
        "generated_at_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "input": {
            "name": input_path.name,
            "kind": "zip" if input_path.is_file() else "directory",
            "size_bytes": input_path.stat().st_size if input_path.is_file() else None,
            "sha256": sha256_file(input_path) if input_path.is_file() else None,
            "scan_root_name": scan_root.name,
        },
        "status": status_from_findings(findings),
        "summary": {
            "files_seen": scanned_files,
            "text_files_scanned": scanned_text_files,
            "finding_count": len(findings),
            "findings_by_severity": counts,
        },
        "archive_checks": asdict(archive_checks),
        "manifest_checks": asdict(manifest_checks),
        "findings": [asdict(finding) for finding in findings],
        "limitations": [
            "Pattern matching is intentionally high-signal and not exhaustive.",
            "Text-pattern scanning is UTF-8-oriented; other encodings such as UTF-16 may not be fully inspected.",
            "Binary content is not inspected beyond ZIP structure and CRC.",
            "A PASS is not a legal, privacy, malware, or security guarantee.",
        ],
    }


def run_scan(
    input_path: Path,
    manifest: str | None,
    max_text_bytes: int,
    strict_emails: bool,
    max_unpacked_bytes: int = DEFAULT_MAX_UNPACKED_BYTES,
) -> dict[str, Any]:
    if max_text_bytes < 0:
        raise ValueError("--max-text-bytes must be zero or greater")
    if max_unpacked_bytes < 0:
        raise ValueError("--max-unpacked-bytes must be zero or greater")
    if input_path.is_symlink():
        raise ValueError("Input path must not be a symbolic link")
    if not input_path.exists():
        raise FileNotFoundError(input_path.name)

    archive_checks = ArchiveChecks()
    findings: list[Finding] = []
    manifest_checks = ManifestChecks()

    with tempfile.TemporaryDirectory(prefix="research-bundle-preflight-") as temp_name:
        temp_root = Path(temp_name)
        if input_path.is_file():
            if not zipfile.is_zipfile(input_path):
                raise ValueError("File input must be a ZIP archive")
            archive_checks, archive_findings = safe_extract_zip(input_path, temp_root, max_unpacked_bytes)
            findings.extend(archive_findings)
            scan_root = find_common_root(temp_root)
        elif input_path.is_dir():
            scan_root = input_path.resolve()
        else:
            raise ValueError("Input must be a ZIP archive or directory")

        scanned_files = 0
        scanned_text_files = 0
        if not any(f.code in {"UNSAFE_ARCHIVE_PATH", "DUPLICATE_ARCHIVE_NAME", "ARCHIVE_SYMLINK", "ENCRYPTED_ARCHIVE_ENTRY", "ZIP_CRC_FAILURE", "ARCHIVE_TOO_LARGE"} for f in findings):
            for linked_path in sorted(scan_root.rglob("*")):
                if linked_path.is_symlink():
                    findings.append(
                        Finding(
                            code="DIRECTORY_SYMLINK",
                            severity="HIGH",
                            path=linked_path.relative_to(scan_root).as_posix(),
                            line=None,
                            message="Scanned directory contains a symbolic link.",
                        )
                    )
            for path in iter_files(scan_root):
                scanned_files += 1
                display_path = path.relative_to(scan_root).as_posix()
                if is_probably_text(path, max_text_bytes):
                    scanned_text_files += 1
                    findings.extend(scan_text_file(path, display_path, strict_emails))

            manifest_path = discover_manifest(scan_root, manifest)
            if manifest_path is not None:
                if not manifest_path.is_file():
                    findings.append(
                        Finding(
                            code="MANIFEST_NOT_FOUND",
                            severity="HIGH",
                            path=manifest_path.name,
                            line=None,
                            message="Requested or auto-discovered manifest is not a file.",
                        )
                    )
                else:
                    try:
                        manifest_checks, manifest_findings = validate_manifest(scan_root, manifest_path)
                        findings.extend(manifest_findings)
                    except (OSError, ValueError, json.JSONDecodeError, csv.Error) as exc:
                        findings.append(
                            Finding(
                                code="MANIFEST_PARSE_ERROR",
                                severity="HIGH",
                                path=manifest_path.name,
                                line=None,
                                message=f"Could not parse or validate manifest ({type(exc).__name__}).",
                            )
                        )

        return build_report(
            input_path=input_path,
            scan_root=scan_root,
            archive_checks=archive_checks,
            manifest_checks=manifest_checks,
            findings=findings,
            scanned_files=scanned_files,
            scanned_text_files=scanned_text_files,
        )


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(
        description="Preflight a research ZIP/directory for structural, manifest, and privacy risks."
    )
    result.add_argument("input", type=Path, help="ZIP archive or directory to inspect")
    result.add_argument(
        "--manifest",
        help="Manifest path relative to the scan root; CSV or JSON. Auto-discovers PACKAGE_MANIFEST.*.",
    )
    result.add_argument(
        "--json-output",
        type=Path,
        help="Write the JSON report to this path instead of stdout.",
    )
    result.add_argument(
        "--max-text-bytes",
        type=int,
        default=DEFAULT_MAX_TEXT_BYTES,
        help=f"Maximum size of a file scanned as text (default: {DEFAULT_MAX_TEXT_BYTES}).",
    )
    result.add_argument(
        "--max-unpacked-bytes",
        type=int,
        default=DEFAULT_MAX_UNPACKED_BYTES,
        help=f"Refuse a ZIP that would unpack to more than this (default: {DEFAULT_MAX_UNPACKED_BYTES}).",
    )
    result.add_argument(
        "--strict-emails",
        action="store_true",
        help="Report email addresses as MEDIUM-severity findings.",
    )
    return result


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        report = run_scan(
            input_path=args.input.expanduser(),
            manifest=args.manifest,
            max_text_bytes=args.max_text_bytes,
            strict_emails=args.strict_emails,
            max_unpacked_bytes=args.max_unpacked_bytes,
        )
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile) as exc:
        input_name = args.input.name or "."
        print(f"{TOOL_NAME}: {type(exc).__name__}: operation failed for {input_name}", file=sys.stderr)
        return 2

    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.json_output:
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
