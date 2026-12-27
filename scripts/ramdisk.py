#!/usr/bin/env python3
"""Gzip and newc CPIO helpers for the cancro ramdisk."""
from __future__ import annotations

import argparse
import gzip
import json
import stat
import sys
import zlib
from pathlib import Path, PurePosixPath


def align(value: int, boundary: int = 4) -> int:
    return (value + boundary - 1) & ~(boundary - 1)


def gunzip_exact(data: bytes) -> bytes:
    """Decompress one gzip member and reject trailing data or truncation."""
    obj = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = obj.decompress(data) + obj.flush()
    if not obj.eof or obj.unused_data:
        raise ValueError("gzip stream has trailing data or was truncated")
    return out


def parse_cpio(data: bytes) -> tuple[list[dict], int]:
    entries: list[dict] = []
    pos = 0
    while pos + 110 <= len(data):
        if data[pos:pos + 6] != b"070701":
            raise ValueError(f"bad newc magic at {pos:#x}")
        fields = [
            int(data[pos + 6 + 8 * i:pos + 6 + 8 * (i + 1)], 16)
            for i in range(13)
        ]
        (
            ino, mode, uid, gid, nlink, mtime, filesize, devmajor, devminor,
            rdevmajor, rdevminor, namesize, check,
        ) = fields
        name_start = pos + 110
        name_raw = data[name_start:name_start + namesize]
        if len(name_raw) != namesize or not name_raw.endswith(b"\0"):
            raise ValueError("invalid CPIO name")
        name = name_raw[:-1].decode("utf-8", "surrogateescape")
        data_start = align(name_start + namesize)
        raw = data[data_start:data_start + filesize]
        if len(raw) != filesize:
            raise ValueError("truncated CPIO entry data")
        pos = align(data_start + filesize)
        if name == "TRAILER!!!":
            return entries, pos
        entries.append({
            "name": name, "ino": ino, "mode": mode, "uid": uid, "gid": gid,
            "nlink": nlink, "mtime": mtime, "size": filesize,
            "devmajor": devmajor, "devminor": devminor,
            "rdevmajor": rdevmajor, "rdevminor": rdevminor,
            "check": check, "data": raw,
        })
    raise ValueError("CPIO archive has no TRAILER!!!")


def pack_cpio(entries: list[dict]) -> bytes:
    out = bytearray()
    for entry in entries:
        name = entry["name"].encode("utf-8") + b"\0"
        data = entry["data"]
        values = [
            entry["ino"], entry["mode"], entry["uid"], entry["gid"],
            entry["nlink"], entry["mtime"], len(data),
            entry.get("devmajor", 0), entry.get("devminor", 0),
            entry.get("rdevmajor", 0), entry.get("rdevminor", 0),
            len(name), entry.get("check", 0),
        ]
        header = b"070701" + b"".join(
            f"{value:08x}".encode("ascii") for value in values
        )
        if len(header) != 110:
            raise AssertionError("bad CPIO header length")
        out += header + name
        out += b"\0" * (-len(out) % 4)
        out += data
        out += b"\0" * (-len(out) % 4)
    trailer_name = b"TRAILER!!!\0"
    values = [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(trailer_name), 0]
    out += b"070701" + b"".join(
        f"{value:08x}".encode("ascii") for value in values
    )
    out += trailer_name
    out += b"\0" * (-len(out) % 4)
    return bytes(out)


def norm_cpio_path(name: str) -> str:
    normalized = name[2:] if name.startswith("./") else name
    parsed = PurePosixPath(normalized)
    if (
        not normalized or normalized in (".", "..")
        or parsed.is_absolute() or ".." in parsed.parts
    ):
        raise ValueError(f"unsafe CPIO path {name!r}")
    return parsed.as_posix()


def new_cpio_entry(name: str, data: bytes, ino: int, mode: int) -> dict:
    return {
        "name": name, "ino": ino, "mode": mode, "uid": 0, "gid": 0,
        "nlink": 1, "mtime": 0, "size": len(data), "devmajor": 0,
        "devminor": 0, "rdevmajor": 0, "rdevminor": 0, "check": 0,
        "data": data,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="gzip or raw newc CPIO")
    args = parser.parse_args(argv)
    raw = args.archive.read_bytes()
    if raw.startswith(b"\x1f\x8b"):
        raw = gunzip_exact(raw)
    entries, consumed = parse_cpio(raw)
    print(json.dumps({
        "archive_bytes": len(raw),
        "consumed_bytes": consumed,
        "entries": len(entries),
        "regular_files": sum(stat.S_ISREG(e["mode"]) for e in entries),
        "names": [norm_cpio_path(e["name"]) for e in entries],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
