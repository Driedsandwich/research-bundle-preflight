#!/usr/bin/env python3
"""Preflight a research handoff bundle before external publication.

The tool uses only Python's standard library. It checks ZIP structure, optional
manifest integrity, and a deliberately small set of high-signal privacy/secret
patterns. It does not replace malware scanning, legal review, or a full secret
scanner.
"""

from __future__ import annotations

import argparse
import bz2
import codecs
import csv
import gzip
import hashlib
import json
import lzma
import os
import re
import shutil
import stat
import struct
import sys
import tarfile
import tempfile
import zipfile
import zlib
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO, Iterable, Iterator, Sequence

TOOL_NAME = "research-bundle-preflight"
REPORT_SCHEMA = "research-bundle-preflight-report-v1"
# Files are searched in windows of this many characters. Neighbouring windows share the overlap,
# so a match shorter than the overlap is found whole wherever a window ends.
WINDOW_CHARS = 1 << 20
OVERLAP_CHARS = 1 << 16
MAX_NESTING = 5
DEFAULT_MAX_UNPACKED_BYTES = 4 * 1024**3
MAX_ARCHIVE_MEMBERS = 100_000
TEXT_SUFFIXES = {
    ".cfg", ".conf", ".csv", ".env", ".ini", ".json", ".jsonl", ".log",
    ".md", ".py", ".rst", ".sh", ".toml", ".tsv", ".txt", ".yaml", ".yml",
}

# Formats whose content is compressed or encrypted and that the standard library cannot open.
OPAQUE_FORMATS: Sequence[tuple[bytes, str]] = (
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "RAR"),
    (b"\x28\xb5\x2f\xfd", "Zstandard"),
    (b"\x04\x22\x4d\x18", "LZ4"),
    (b"\x1f\x9d", "compress"),
    (b"MSCF", "CAB"),
    (b"PACK\x00\x00\x00", "Git pack"),
    (b"PAR1", "Parquet"),
    (b"\x89HDF\r\n\x1a\n", "HDF5"),
)


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    path: str
    line: int | None
    message: str
    fingerprint: str | None = None
    redacted_preview: str | None = None


@dataclass(frozen=True)
class Uninspected:
    """Something in the bundle whose content the pattern scan did not read."""

    path: str
    size_bytes: int | None
    reason: str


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


# Word edges are ASCII-only: Japanese and other letters next to a token must not hide it.
EDGE = r"(?a:\b)"

SECRET_PATTERNS: Sequence[tuple[str, str, re.Pattern[str]]] = (
    (
        "OPENAI_STYLE_TOKEN",
        "HIGH",
        re.compile(EDGE + r"sk-(?:proj-)?[A-Za-z0-9_-]{16,}" + EDGE),
    ),
    (
        "GITHUB_TOKEN",
        "HIGH",
        re.compile(EDGE + r"(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})" + EDGE),
    ),
    ("AWS_ACCESS_KEY", "HIGH", re.compile(EDGE + r"(?:AKIA|ASIA)[0-9A-Z]{16}" + EDGE)),
    ("SLACK_TOKEN", "HIGH", re.compile(EDGE + r"xox[baprs]-[A-Za-z0-9-]{10,}" + EDGE)),
    (
        "PRIVATE_KEY_HEADER",
        "HIGH",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ),
)

LOCAL_PATH_PATTERNS: Sequence[tuple[str, str, re.Pattern[str]]] = (
    ("CONTAINER_DATA_PATH", "MEDIUM", re.compile(r"(?<![A-Za-z0-9_])/mnt" + r"/data(?:/|(?a:\b))")),
    ("POSIX_HOME_PATH", "MEDIUM", re.compile(r"(?<![A-Za-z0-9_])/(?:home|Users)/[^/\s]+/")),
    ("WINDOWS_USER_PATH", "MEDIUM", re.compile(EDGE + r"[A-Za-z]:\\Users\\[^\\\s]+\\")),
)

EMAIL_PATTERN = re.compile(EDGE + r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}" + EDGE)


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


def redact_name(name: str) -> str:
    # File names are printed in the report, so a secret used as a name must not survive there.
    for _, _, pattern in SECRET_PATTERNS:
        name = pattern.sub("<redacted>", name)
    return name


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:16]


def find_common_root(root: Path) -> Path:
    children = [p for p in root.iterdir() if p.name not in {".DS_Store", "__MACOSX"}]
    if len(children) == 1 and children[0].is_dir():
        return children[0]
    return root


def zip_side_channels(source: Path, archive: zipfile.ZipFile) -> tuple[list[bytes], int]:
    """Return the ZIP's comments and extra fields, and how many bytes belong to no listed member."""
    infos = sorted(archive.infolist(), key=lambda info: info.header_offset)
    texts = [archive.comment]
    unlisted = 0
    with source.open("rb") as handle:
        position = 0
        for info in infos:
            texts += [info.comment, info.extra]
            unlisted += max(0, info.header_offset - position)
            handle.seek(info.header_offset)
            header = handle.read(30)
            if len(header) < 30:
                raise zipfile.BadZipFile("Truncated member header")
            name_length, extra_length = struct.unpack("<HH", header[26:])
            handle.seek(name_length, os.SEEK_CUR)
            texts.append(handle.read(extra_length))
            position = handle.tell() + info.compress_size
            if info.flag_bits & 0x8:
                # An optional data descriptor of 12 to 24 bytes repeats the CRC and sizes.
                handle.seek(position)
                descriptor = handle.read(4) == b"PK\x07\x08"
                large = info.file_size > 0xFFFFFFFF or info.compress_size > 0xFFFFFFFF or b"\x01\x00" == texts[-1][:2]
                position += 12 + 4 * descriptor + 8 * large
        unlisted += max(0, archive.start_dir - position)
        handle.seek(archive.start_dir)
        while (entry := handle.read(46))[:4] == b"PK\x01\x02":
            handle.seek(sum(struct.unpack("<HHH", entry[28:34])), os.SEEK_CUR)
        end = handle.tell() - len(entry)
        tail = source.stat().st_size - end - 22 - len(archive.comment)
        # 76 bytes: the ZIP64 end record and its locator.
        handle.seek(end)
        unlisted += max(0, tail - 76 if handle.read(4) == b"PK\x06\x06" else tail)
    return [text for text in texts if text], unlisted


def safe_extract_zip(
    source: Path,
    destination: Path,
    max_unpacked_bytes: int = DEFAULT_MAX_UNPACKED_BYTES,
    uninspected: list[Uninspected] | None = None,
    strict_emails: bool = False,
) -> tuple[ArchiveChecks, list[Finding]]:
    checks = ArchiveChecks(performed=True)
    findings: list[Finding] = []
    uninspected = [] if uninspected is None else uninspected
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
        texts, unlisted = zip_side_channels(source, archive)
        for text in texts:
            findings.extend(scan_text(text.decode("utf-8", errors="replace"), source.name, strict_emails, line=False))
        if unlisted:
            uninspected.append(Uninspected(source.name, unlisted, "ZIP bytes that belong to no listed member"))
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
            # "./a" and "a" unpack to the same file, so the second would replace the first.
            unpacked_name = PurePosixPath(name).as_posix()
            if unpacked_name in seen:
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
            seen.add(unpacked_name)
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
                if info.file_size:
                    uninspected.append(Uninspected(name, info.file_size, "ZIP directory entry that carries data"))
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info, "r") as src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst)

    return checks, findings


def file_size(path: Path) -> int | None:
    try:
        return path.lstat().st_size
    except OSError:
        return None


def walk_tree(root: Path, base: Path) -> tuple[list[Path], list[Path], list[Uninspected]]:
    """List regular files and symbolic links under root, and everything that could not be looked at."""
    files: list[Path] = []
    links: list[Path] = []
    skipped: list[Uninspected] = []

    def unreadable(error: OSError) -> None:
        path = Path(error.filename)
        skipped.append(Uninspected(display_name(path, base), None, "directory could not be read"))

    for folder, folder_names, file_names in os.walk(root, onerror=unreadable, followlinks=False):
        for name in (*folder_names, *file_names):
            path = Path(folder, name)
            try:
                mode = path.lstat().st_mode
            except OSError:
                skipped.append(Uninspected(display_name(path, base), None, "could not be read"))
                continue
            if stat.S_ISLNK(mode):
                links.append(path)
            elif stat.S_ISREG(mode):
                files.append(path)
            elif not stat.S_ISDIR(mode):
                skipped.append(Uninspected(display_name(path, base), None, "not a regular file"))
    return sorted(files), sorted(links), skipped


def display_name(path: Path, base: Path) -> str:
    # Members beside the common root (such as __MACOSX) are shown as ../name.
    return path.relative_to(base).as_posix() if path.is_relative_to(base) else f"../{path.relative_to(base.parent).as_posix()}"


LINE_BREAK = re.compile(r"\r\n|[\n\r\x0b\x0c\x1c-\x1e\x85\u2028\u2029]")


def decoded(handle: BinaryIO, encoding: str) -> Iterator[str]:
    decoder = codecs.getincrementaldecoder(encoding)(errors="replace")
    while chunk := handle.read(WINDOW_CHARS):
        yield decoder.decode(chunk)
    if encoding.startswith("utf-16"):
        # Read from an odd offset, big-endian text lacks the last zero byte of its last character.
        yield decoder.decode(b"\0")
    yield decoder.decode(b"", final=True)


def scan_stream(pieces: Iterable[str], display_path: str, strict_emails: bool) -> list[Finding]:
    """Search text of any length for every pattern while holding only one window of it."""
    patterns = [(*item, "Potential secret or environment-specific path detected.") for item in (*SECRET_PATTERNS, *LOCAL_PATH_PATTERNS)]
    if strict_emails:
        patterns.append(("EMAIL_ADDRESS", "MEDIUM", EMAIL_PATTERN, "Email address detected under --strict-emails."))
    found: list[tuple[int, int, int, Finding]] = []
    window = ""
    position = 0  # characters before the window
    line_base = 1
    resume = [0] * len(patterns)  # where each pattern goes on, in characters from the start

    def search(cut: int) -> None:
        """Record the matches that start before cut; later ones wait until more text has arrived."""
        hits = []
        for index, (code, severity, pattern, message) in enumerate(patterns):
            for match in pattern.finditer(window, max(0, resume[index] - position)):
                if match.start() >= cut:
                    break
                resume[index] = position + match.end()
                hits.append((match.start(), index, code, severity, message, match.group(0)))
            resume[index] = max(resume[index], position + cut)
        line, counted = line_base, 0
        for start, index, code, severity, message, value in sorted(hits):
            line += sum(1 for _ in LINE_BREAK.finditer(window, counted, start))
            counted = start
            found.append((line, index, position + start, Finding(
                code=code,
                severity=severity,
                path=display_path,
                line=line,
                message=message,
                fingerprint=fingerprint(value),
                redacted_preview=redact_preview(value),
            )))

    for piece in pieces:
        window += piece
        cut = len(window) - OVERLAP_CHARS
        if cut < WINDOW_CHARS // 2:
            continue
        search(cut)
        # Keep one searched character, so that the next search still sees a word edge there,
        # and never part a CR from its LF.
        keep = cut - 1 - (window[cut - 2] == "\r")
        line_base += sum(1 for _ in LINE_BREAK.finditer(window, 0, keep))
        position += keep
        window = window[keep:]
    search(len(window) + 1)
    return [item[3] for item in sorted(found, key=lambda item: item[:3])]


class Inspector:
    """Searches files to the end, and the files packed inside them."""

    def __init__(self, max_text_bytes: int | None, strict_emails: bool, unpack_budget: int) -> None:
        self.max_text_bytes = max_text_bytes
        self.strict_emails = strict_emails
        self.unpack_budget = unpack_budget
        self.member_budget = MAX_ARCHIVE_MEMBERS
        self.findings: list[Finding] = []
        self.uninspected: list[Uninspected] = []
        self.text_files = 0
        self.binary_files = 0
        self.nested_files = 0

    def skip(self, path: Path, display_path: str, reason: str) -> None:
        self.uninspected.append(Uninspected(display_path, file_size(path), reason))

    def inspect(self, path: Path, display_path: str, depth: int = 0) -> None:
        self.nested_files += depth > 0
        self.findings.extend(scan_text(display_path.rpartition("!/")[2], display_path, self.strict_emails, line=False))
        if self.max_text_bytes is not None and path.stat().st_size > self.max_text_bytes:
            self.skip(path, display_path, "larger than --max-text-bytes")
            return
        try:
            own = self.search(path, display_path)
            with path.open("rb") as handle:
                head = handle.read(1024)
        except OSError:
            self.findings.append(
                Finding(
                    code="TEXT_READ_ERROR",
                    severity="LOW",
                    path=display_path,
                    line=None,
                    message="Could not read candidate text file.",
                )
            )
            self.skip(path, display_path, "could not be read")
            return
        before = len(self.findings)
        self.open_container(path, display_path, head, depth)
        # A member stored without compression was already seen in the container's own bytes.
        inside = {(finding.code, finding.fingerprint) for finding in self.findings[before:]}
        self.findings.extend(finding for finding in own if (finding.code, finding.fingerprint) not in inside)

    def search(self, path: Path, display_path: str) -> list[Finding]:
        has_nul = not_utf8 = has_escape = False

        def watched(pieces: Iterable[str]) -> Iterator[str]:
            nonlocal has_nul, not_utf8, has_escape
            for piece in pieces:
                has_nul = has_nul or "\0" in piece
                not_utf8 = not_utf8 or "\ufffd" in piece
                has_escape = has_escape or "\x1b" in piece
                yield piece

        with path.open("rb") as handle:
            bom = handle.read(4)
            handle.seek(0)
            findings = scan_stream(watched(decoded(handle, "utf-8")), display_path, self.strict_emails)
            # Other encodings, as (name, first byte). UTF-16 is tried at both alignments, which covers
            # big-endian text and UTF-16 strings inside a binary file.
            others: list[tuple[str, int]] = []
            if bom in (b"\xff\xfe\0\0", b"\0\0\xfe\xff"):
                others.append(("utf-32", 0))
            elif has_nul:
                others += [("utf-16-le", 0), ("utf-16-le", 1)]
            else:
                others += [("cp932", 0)] * not_utf8 + [("iso2022_jp", 0)] * has_escape
            for encoding, offset in others:
                handle.seek(offset)
                known = {(finding.code, finding.fingerprint) for finding in findings}
                extra = scan_stream(decoded(handle, encoding), display_path, self.strict_emails)
                findings += [finding for finding in extra if (finding.code, finding.fingerprint) not in known]
        if has_nul and path.suffix.lower() not in TEXT_SUFFIXES:
            self.binary_files += 1
            if self.strict_emails:
                # Random bytes often look like a short address, so a match here would mean nothing.
                findings = [finding for finding in findings if finding.code != "EMAIL_ADDRESS"]
                self.skip(path, display_path, "binary file, not searched for email addresses")
            return [replace(finding, line=None) for finding in findings]
        self.text_files += 1
        return findings

    def open_container(self, path: Path, display_path: str, head: bytes, depth: int) -> None:
        for magic, name in OPAQUE_FORMATS:
            if head.startswith(magic):
                self.skip(path, display_path, f"{name} content cannot be opened")
                return
        if b"%PDF-" in head:
            self.skip(path, display_path, "PDF streams may be compressed and are not decoded")
            return
        packed = (
            head.startswith((b"\x1f\x8b", b"\xfd7zXZ\0", b"x\x01", b"x\x9c", b"x\xda"))
            or head.startswith(b"BZh") and head[4:10] in (b"1AY&SY", b"\x17rE8P\x90")
        )
        is_tar = head[257:262] == b"ustar" or path.suffix.lower() == ".tar"
        if not (packed or is_tar or zipfile.is_zipfile(path) or head.startswith(b"PK\x03\x04")):
            return
        if depth >= MAX_NESTING:
            self.skip(path, display_path, f"nested more than {MAX_NESTING} levels deep")
            return
        try:
            with tempfile.TemporaryDirectory(prefix="research-bundle-preflight-") as temp_name:
                if packed:
                    target = Path(temp_name, "content")
                    if self.unpack(self.unpacked_chunks(path, head), target):
                        self.inspect(target, f"{display_path}!/content", depth + 1)
                    else:
                        self.skip(path, display_path, "unpacks past --max-unpacked-bytes")
                elif is_tar:
                    self.open_tar(path, display_path, Path(temp_name, "member"), depth)
                else:
                    self.open_zip(path, display_path, Path(temp_name), depth)
        except (OSError, EOFError, ValueError, RuntimeError, zlib.error, lzma.LZMAError, tarfile.TarError, zipfile.BadZipFile):
            self.skip(path, display_path, "could not be unpacked")

    @staticmethod
    def unpacked_chunks(path: Path, head: bytes) -> Iterator[bytes]:
        if head.startswith(b"x"):
            unpacker = zlib.decompressobj()
            with path.open("rb") as handle:
                while not unpacker.eof:
                    chunk = unpacker.unconsumed_tail or handle.read(1 << 16)
                    if not chunk:
                        raise EOFError("Truncated zlib stream")
                    yield unpacker.decompress(chunk, 1 << 20)
                if unpacker.unused_data or handle.read(1):
                    raise ValueError("Data after the zlib stream")
            return
        opener = gzip.open if head.startswith(b"\x1f") else lzma.open if head.startswith(b"\xfd") else bz2.open
        with opener(path, "rb") as stream:
            while chunk := stream.read(1 << 20):
                yield chunk

    def unpack(self, chunks: Iterable[bytes], target: Path) -> bool:
        """Write chunks to target; return False when the unpacking budget runs out."""
        with target.open("wb") as handle:
            for chunk in chunks:
                self.unpack_budget -= len(chunk)
                if self.unpack_budget < 0:
                    return False
                handle.write(chunk)
        return True

    def open_tar(self, path: Path, display_path: str, target: Path, depth: int) -> None:
        with tarfile.open(path, "r:") as archive:
            for member in archive:
                name = f"{display_path}!/{member.name}"
                self.member_budget -= 1
                if self.member_budget < 0:
                    self.skip(path, display_path, f"more than {MAX_ARCHIVE_MEMBERS} nested members")
                    return
                if member.isfile():
                    source = archive.extractfile(member)
                    assert source is not None
                    with source:
                        fits = self.unpack(iter(lambda: source.read(1 << 20), b""), target)
                    if not fits:
                        self.skip(path, display_path, "unpacks past --max-unpacked-bytes")
                        return
                    self.inspect(target, name, depth + 1)
                elif not member.isdir() and not member.islnk():
                    self.uninspected.append(Uninspected(name, None, "tar member that is not a regular file"))

    def open_zip(self, path: Path, display_path: str, folder: Path, depth: int) -> None:
        skipped: list[Uninspected] = []
        checks, findings = safe_extract_zip(path, folder, max(0, self.unpack_budget), skipped, self.strict_emails)
        self.member_budget -= checks.member_count
        if self.member_budget < 0 or any(finding.code == "ARCHIVE_TOO_LARGE" for finding in findings):
            self.skip(path, display_path, "nested ZIP is larger than the unpacking limits")
            return
        inner = f"{display_path}!/"
        self.findings.extend(
            replace(finding, path=display_path if finding.path == path.name else inner + finding.path) for finding in findings
        )
        self.uninspected.extend(
            replace(item, path=display_path if item.path == path.name else inner + item.path) for item in skipped
        )
        files, _, _ = walk_tree(folder, folder)
        self.unpack_budget -= sum(file.stat().st_size for file in files)
        for file in files:
            self.inspect(file, inner + file.relative_to(folder).as_posix(), depth + 1)


def scan_text(text: str, display_path: str, strict_emails: bool, line: bool = True) -> list[Finding]:
    """Search text for every pattern; line=False is for text that has no line numbers, such as a name."""
    findings: list[Finding] = []
    for line_no, content in enumerate(text.splitlines(), start=1):
        for code, severity, pattern in (*SECRET_PATTERNS, *LOCAL_PATH_PATTERNS):
            for match in pattern.finditer(content):
                value = match.group(0)
                findings.append(
                    Finding(
                        code=code,
                        severity=severity,
                        path=display_path,
                        line=line_no if line else None,
                        message="Potential secret or environment-specific path detected.",
                        fingerprint=fingerprint(value),
                        redacted_preview=redact_preview(value),
                    )
                )
        if strict_emails:
            for match in EMAIL_PATTERN.finditer(content):
                value = match.group(0)
                findings.append(
                    Finding(
                        code="EMAIL_ADDRESS",
                        severity="MEDIUM",
                        path=display_path,
                        line=line_no if line else None,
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


def status_from_findings(findings: Sequence[Finding], uninspected: Sequence[Uninspected] = ()) -> str:
    severities = {finding.severity for finding in findings}
    if "HIGH" in severities:
        return "FAIL"
    if uninspected:
        return "INCOMPLETE"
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
    uninspected: Sequence[Uninspected] = (),
    scanned_binary_files: int = 0,
    nested_files: int = 0,
) -> dict[str, Any]:
    counts: dict[str, int] = {}
    for item in findings:
        counts[item.severity] = counts.get(item.severity, 0) + 1
    return {
        "schema": REPORT_SCHEMA,
        "tool": TOOL_NAME,
        "generated_at_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "input": {
            "name": redact_name(input_path.name),
            "kind": "zip" if input_path.is_file() else "directory",
            "size_bytes": input_path.stat().st_size if input_path.is_file() else None,
            "sha256": sha256_file(input_path) if input_path.is_file() else None,
            "scan_root_name": redact_name(scan_root.name),
        },
        "status": status_from_findings(findings, uninspected),
        "summary": {
            "files_seen": scanned_files,
            "text_files_scanned": scanned_text_files,
            "binary_files_searched": scanned_binary_files,
            "nested_files_inspected": nested_files,
            "uninspected_count": len(uninspected),
            "finding_count": len(findings),
            "findings_by_severity": counts,
        },
        "archive_checks": asdict(archive_checks),
        "manifest_checks": asdict(manifest_checks),
        "findings": [asdict(finding) | {"path": redact_name(finding.path)} for finding in findings],
        "uninspected": [asdict(item) | {"path": redact_name(item.path)} for item in uninspected],
        "limitations": [
            "Pattern matching is intentionally high-signal and not exhaustive.",
            "Text is searched as UTF-8, UTF-16, UTF-32 with a byte-order mark, Shift_JIS, and ISO-2022-JP.",
            "Binary files are searched only for patterns that appear literally in their bytes; pictures and sound are not read.",
            "A PASS is not a legal, privacy, malware, or security guarantee.",
        ],
    }


def run_scan(
    input_path: Path,
    manifest: str | None,
    max_text_bytes: int | None,
    strict_emails: bool,
    max_unpacked_bytes: int = DEFAULT_MAX_UNPACKED_BYTES,
) -> dict[str, Any]:
    if max_text_bytes is not None and max_text_bytes < 0:
        raise ValueError("--max-text-bytes must be zero or greater")
    if max_unpacked_bytes < 0:
        raise ValueError("--max-unpacked-bytes must be zero or greater")
    if input_path.is_symlink():
        raise ValueError("Input path must not be a symbolic link")
    if not input_path.exists():
        raise FileNotFoundError(input_path.name)

    archive_checks = ArchiveChecks()
    findings: list[Finding] = []
    uninspected: list[Uninspected] = []
    manifest_checks = ManifestChecks()

    with tempfile.TemporaryDirectory(prefix="research-bundle-preflight-") as temp_name:
        temp_root = Path(temp_name)
        if input_path.is_file():
            if not zipfile.is_zipfile(input_path):
                raise ValueError("File input must be a ZIP archive")
            archive_checks, archive_findings = safe_extract_zip(
                input_path, temp_root, max_unpacked_bytes, uninspected, strict_emails
            )
            findings.extend(archive_findings)
            walk_root = temp_root
            scan_root = find_common_root(temp_root)
        elif input_path.is_dir():
            walk_root = scan_root = input_path.resolve()
        else:
            raise ValueError("Input must be a ZIP archive or directory")

        scanned_files = 0
        scanned_text_files = scanned_binary_files = nested_files = 0
        if not any(f.code in {"UNSAFE_ARCHIVE_PATH", "DUPLICATE_ARCHIVE_NAME", "ARCHIVE_SYMLINK", "ENCRYPTED_ARCHIVE_ENTRY", "ZIP_CRC_FAILURE", "ARCHIVE_TOO_LARGE"} for f in findings):
            files, links, skipped = walk_tree(walk_root, scan_root)
            uninspected.extend(skipped)
            if not files and not links and not skipped:
                uninspected.append(Uninspected(".", None, "no files were found"))
            for linked_path in links:
                findings.append(
                    Finding(
                        code="DIRECTORY_SYMLINK",
                        severity="HIGH",
                        path=display_name(linked_path, scan_root),
                        line=None,
                        message="Scanned directory contains a symbolic link.",
                    )
                )
            inspector = Inspector(max_text_bytes, strict_emails, max_unpacked_bytes)
            for path in files:
                scanned_files += 1
                inspector.inspect(path, display_name(path, scan_root))
            findings.extend(inspector.findings)
            uninspected.extend(inspector.uninspected)
            scanned_text_files = inspector.text_files
            scanned_binary_files = inspector.binary_files
            nested_files = inspector.nested_files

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
            uninspected=uninspected,
            scanned_binary_files=scanned_binary_files,
            nested_files=nested_files,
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
        help="Do not search files larger than this; they make the result INCOMPLETE (default: no limit).",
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
