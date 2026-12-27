#!/usr/bin/env python3
"""Android boot image parser/packer for the cancro boot-image format."""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path


BOOT_HEADER_STRUCT = struct.Struct("<8s10I16s512s32s1024s")
PAGE = 2048
KERNEL_ADDR = 0x00008000
RAMDISK_ADDR = 0x01000000
SECOND_ADDR = 0x00F00000
TAGS_ADDR = 0x00000100
CMD_LINE = (
    b"console=ttyHSL0,115200,n8 androidboot.hardware=qcom user_debug=31 "
    b"msm_rtb.filter=0x37 ehci-hcd.park=3"
)


def align(n: int, page: int = PAGE) -> int:
    return (n + page - 1) & ~(page - 1)


def parse_boot_image(data: bytes) -> dict:
    """Parse an Android boot image and return its header and raw sections."""
    if len(data) < BOOT_HEADER_STRUCT.size:
        raise ValueError("truncated boot image")
    values = BOOT_HEADER_STRUCT.unpack_from(data, 0)
    keys = (
        "magic", "kernel_size", "kernel_addr", "ramdisk_size", "ramdisk_addr",
        "second_size", "second_addr", "tags_addr", "page_size", "dt_size",
        "unused", "name", "cmdline_raw", "id", "extra_cmdline",
    )
    header = dict(zip(keys, values))
    if header["magic"] != b"ANDROID!":
        raise ValueError("bad boot image magic")
    page = header["page_size"]
    if page not in (2048, 4096, 8192, 16384) or BOOT_HEADER_STRUCT.size > page:
        raise ValueError("unsupported boot page size")
    pos = page
    sections: dict[str, bytes] = {}
    offsets: dict[str, int] = {}
    for name, size_key in (
        ("kernel", "kernel_size"), ("ramdisk", "ramdisk_size"),
        ("second", "second_size"), ("dt", "dt_size"),
    ):
        size = header[size_key]
        raw = data[pos:pos + size]
        if len(raw) != size:
            raise ValueError(f"truncated boot {name} section")
        sections[name] = raw
        offsets[name] = pos
        pos += align(size, page)
    header["sections"] = sections
    header["offsets"] = offsets
    header["computed_end"] = pos
    header["file_size"] = len(data)
    header["padding_zero"] = all(byte == 0 for byte in data[pos:])
    return header


def pack_boot(kernel: bytes, ramdisk_gz: bytes, dt: bytes) -> tuple[bytes, bytes]:
    """Pack kernel, compressed ramdisk and QCDT into a boot image."""
    digest = hashlib.sha1(kernel + ramdisk_gz + dt).digest()
    boot_id = digest + b"\0" * 12
    header = BOOT_HEADER_STRUCT.pack(
        b"ANDROID!", len(kernel), KERNEL_ADDR, len(ramdisk_gz), RAMDISK_ADDR,
        0, SECOND_ADDR, TAGS_ADDR, PAGE, len(dt), 0, b"\0" * 16,
        CMD_LINE + b"\0" * (512 - len(CMD_LINE)), boot_id, b"\0" * 1024,
    )
    image = bytearray(header + b"\0" * (PAGE - len(header)))
    image += kernel + b"\0" * (align(len(kernel)) - len(kernel))
    image += ramdisk_gz + b"\0" * (align(len(ramdisk_gz)) - len(ramdisk_gz))
    image += dt + b"\0" * (align(len(dt)) - len(dt))
    return bytes(image), digest


def _summary(header: dict) -> dict:
    return {
        "magic": header["magic"].decode("ascii", "replace"),
        "file_size": header["file_size"],
        "computed_end": header["computed_end"],
        "padding_zero": header["padding_zero"],
        "page_size": header["page_size"],
        "kernel_size": header["kernel_size"],
        "ramdisk_size": header["ramdisk_size"],
        "dt_size": header["dt_size"],
        "boot_id": header["id"][:20].hex(),
        "sections_sha256": {
            name: hashlib.sha256(raw).hexdigest()
            for name, raw in header["sections"].items()
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", nargs="+", type=Path)
    args = parser.parse_args(argv)
    for path in args.image:
        print(json.dumps({"path": str(path), **_summary(
            parse_boot_image(path.read_bytes())
        )}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
