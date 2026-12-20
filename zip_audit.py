#!/usr/bin/env python3
"""Inspect ZIP archives for unsafe paths and integrity issues without extracting."""
from __future__ import annotations

import argparse
import math
import posixpath
import stat
import sys
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Iterable

_CHUNK_SIZE = 64 * 1024


@dataclass(frozen=True)
class AuditResult:
    members: int
    declared_bytes: int
    checked_members: int
    issues: tuple[tuple[str, str], ...]


def _unsafe_path(name: str, is_directory: bool) -> str | None:
    if not name:
        return "empty member path"
    slash_name = name.replace("\\", "/")
    win_path = PureWindowsPath(name)
    parts = slash_name.split("/")
    if is_directory and parts[-1] == "":
        parts.pop()
    if "\\" in name:
        return "backslash in member path is ambiguous across platforms"
    if slash_name.startswith("/") or win_path.drive or win_path.is_absolute():
        return "absolute member path"
    if any(part in (".", "..") for part in parts):
        return "dot or parent component in member path"
    if any(part == "" for part in parts):
        return "empty component in member path"
    if posixpath.normpath(slash_name) in (".", ".."):
        return "member path resolves outside the archive root"
    return None


def audit_archive(
    path: str | Path,
    *,
    max_member_size: int = 512 * 1024 * 1024,
    max_total_size: int = 2 * 1024 * 1024 * 1024,
    max_ratio: float = 200.0,
) -> AuditResult:
    """Audit ZIP metadata and stream CRC checks within configurable size bounds."""
    if max_member_size <= 0 or max_total_size <= 0 or not math.isfinite(max_ratio) or max_ratio <= 0:
        raise ValueError("all audit limits must be positive finite values")

    issues: list[tuple[str, str]] = []
    def add(name: str, message: str) -> None:
        issues.append((name, message))

    with zipfile.ZipFile(path, "r") as archive:
        infos = archive.infolist()
        declared_bytes = sum(info.file_size for info in infos if not info.is_dir())
        if declared_bytes > max_total_size:
            add("<archive>", f"declared uncompressed size exceeds limit ({max_total_size} bytes)")

        seen: dict[str, str] = {}
        safe_for_read: dict[int, bool] = {}
        for index, info in enumerate(infos):
            name = info.filename
            path_issue = _unsafe_path(name, info.is_dir())
            safe_for_read[index] = path_issue is None
            if path_issue:
                add(name, path_issue)
            normalized = posixpath.normpath(name.replace("\\", "/")).rstrip("/").casefold()
            if normalized in seen:
                add(name, f"member path collides with {seen[normalized]!r} on common filesystems")
            else:
                seen[normalized] = name

            mode = info.external_attr >> 16
            kind = stat.S_IFMT(mode)
            if kind == stat.S_IFLNK:
                add(name, "symbolic link member; inspect manually before extraction")
            elif kind not in (0, stat.S_IFREG, stat.S_IFDIR):
                add(name, "special filesystem object member")
            if info.flag_bits & 0x1:
                add(name, "encrypted member cannot be checked without a password")
            if not info.is_dir():
                if info.file_size > max_member_size:
                    add(name, f"declared member size exceeds limit ({max_member_size} bytes)")
                if info.file_size and (info.compress_size == 0 or info.file_size / info.compress_size > max_ratio):
                    add(name, f"compression ratio exceeds limit ({max_ratio:g})")

        checked = 0
        actual_total = 0
        total_limit_hit = False
        for index, info in enumerate(infos):
            if info.is_dir() or info.flag_bits & 0x1 or info.file_size > max_member_size:
                continue
            if not safe_for_read[index]:
                continue
            if total_limit_hit or actual_total + info.file_size > max_total_size:
                if not total_limit_hit:
                    add("<archive>", f"remaining CRC checks skipped at total size limit ({max_total_size} bytes)")
                    total_limit_hit = True
                continue
            actual = 0
            try:
                with archive.open(info, "r") as stream:
                    while True:
                        remaining = min(max_member_size - actual, max_total_size - actual_total - actual)
                        chunk = stream.read(min(_CHUNK_SIZE, remaining + 1))
                        if not chunk:
                            break
                        actual += len(chunk)
                        if actual > max_member_size:
                            add(info.filename, f"actual member data exceeds limit ({max_member_size} bytes); CRC check stopped")
                            break
                        if actual_total + actual > max_total_size:
                            add("<archive>", f"actual data exceeds total limit ({max_total_size} bytes); CRC check stopped")
                            total_limit_hit = True
                            break
                else_checked = actual <= max_member_size and actual_total + actual <= max_total_size
                actual_total += min(actual, max(0, max_total_size - actual_total))
                if else_checked:
                    checked += 1
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError, OSError, zlib.error) as exc:
                actual_total += min(actual, max(0, max_total_size - actual_total))
                if actual_total >= max_total_size:
                    total_limit_hit = True
                add(info.filename, f"content or CRC check failed ({type(exc).__name__})")

        return AuditResult(len(infos), declared_bytes, checked, tuple(issues))


def _positive_int(value: str) -> int:
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return number


def _positive_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be a positive finite number")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Check ZIP member paths and CRCs without extracting archive contents."
    )
    parser.add_argument("archive", help="path to a ZIP archive")
    parser.add_argument("--max-member-size", type=_positive_int, default=512 * 1024 * 1024,
                        help="maximum uncompressed bytes to inspect per file (default: 512 MiB)")
    parser.add_argument("--max-total-size", type=_positive_int, default=2 * 1024 * 1024 * 1024,
                        help="maximum total uncompressed bytes to inspect (default: 2 GiB)")
    parser.add_argument("--max-ratio", type=_positive_float, default=200.0,
                        help="flag files above this uncompressed/compressed ratio (default: 200)")
    return parser


def main(argv: Iterable[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = audit_archive(
            args.archive,
            max_member_size=args.max_member_size,
            max_total_size=args.max_total_size,
            max_ratio=args.max_ratio,
        )
    except (OSError, zipfile.BadZipFile, zipfile.LargeZipFile, ValueError) as exc:
        print(f"zip-audit: cannot inspect {args.archive!r}: {exc}", file=sys.stderr)
        return 2

    for name, message in result.issues:
        print(f"zip-audit: {name!r}: {message}", file=sys.stderr)
    print(
        f"Checked {args.archive}: {result.members} member(s), "
        f"{result.declared_bytes} declared uncompressed byte(s), "
        f"{result.checked_members} CRC check(s), {len(result.issues)} issue(s)."
    )
    return 1 if result.issues else 0


if __name__ == "__main__":
    raise SystemExit(main())
