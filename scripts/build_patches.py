#!/usr/bin/env python3
"""Build deterministic Cancro Camera Fix boot images and flashable patch ZIPs.

The inputs are read-only MIUI V5 and V6 source directories.  The builder applies
the 76-byte Thumb-2 watermark fix to the V6 camera HAL, builds a persistent
V6-kernel/V5-ramdisk boot image, builds a RAM-only patcher image, and packages
Fastboot and Recovery ZIPs.  It uses only the Python 3 standard library and
never invokes adb, fastboot, or any network service.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import stat
import struct
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import bootimg
import elf_parser
import ramdisk


# ---- Camera HAL watermark patch (Thumb-2) ----

PATCH_VA = 0x60A34
PATCH_END = 0x60A80
PATCH_LEN = PATCH_END - PATCH_VA
PATCH_EXIT = 0x60A80

V6_CAMERA_SIZE = 2_860_716
V6_CAMERA_SHA256 = "8b5cdb3eb0f1c17f9faac745d88f803911a03624880b7be88412289a625fe4bf"
CAMERA_SIZE = 2_860_716
CAMERA_SHA256 = "bed622a8338cc93f08dc03f8959fc6428e4c7a57477e594c9da457092d0e3b34"

EXPECTED_ORIGINAL_HEX = (
    "434618e014f80800a0f1300cbcf1090f02d80bf1010b0ce03a2802d10af1010a"
    "07e02d2801d1013303e0202808bf09f1010908f1010820460c910d920b93dcf7"
    "5eed0c990d9a0b9b8045dbd3"
)
EXPECTED_ORIGINAL_SHA256 = (
    "9fcc8463f914c9c4435f7d62a02790e8ae9d7e0e84c4f71f608ce7a4b74e9fb0"
)


@dataclass(frozen=True)
class SpecInsn:
    addr: int
    halfwords: tuple[int, ...]
    asm: str


# Halfwords are in little-endian halfword order, as a disassembler displays them.
PATCH_SPEC = (
    SpecInsn(0x60A34, (0x4643,), "mov r3, r8"),
    SpecInsn(0x60A36, (0xB1EC,), "cbz r4, 0x60a74"),
    SpecInsn(0x60A38, (0xF814, 0x0008), "ldrb.w r0, [r4, r8]"),
    SpecInsn(0x60A3C, (0xB1B8,), "cbz r0, 0x60a6e"),
    SpecInsn(0x60A3E, (0xF1A0, 0x0C30), "sub.w ip, r0, #0x30"),
    SpecInsn(0x60A42, (0xF1BC, 0x0F09), "cmp.w ip, #9"),
    SpecInsn(0x60A46, (0xD802,), "bhi 0x60a4e"),
    SpecInsn(0x60A48, (0xF10B, 0x0B01), "add.w r11, r11, #1"),
    SpecInsn(0x60A4C, (0xE00C,), "b 0x60a68"),
    SpecInsn(0x60A4E, (0x283A,), "cmp r0, #0x3a"),
    SpecInsn(0x60A50, (0xD102,), "bne 0x60a58"),
    SpecInsn(0x60A52, (0xF10A, 0x0A01), "add.w r10, r10, #1"),
    SpecInsn(0x60A56, (0xE007,), "b 0x60a68"),
    SpecInsn(0x60A58, (0x282D,), "cmp r0, #0x2d"),
    SpecInsn(0x60A5A, (0xD101,), "bne 0x60a60"),
    SpecInsn(0x60A5C, (0x3301,), "adds r3, #1"),
    SpecInsn(0x60A5E, (0xE003,), "b 0x60a68"),
    SpecInsn(0x60A60, (0x2820,), "cmp r0, #0x20"),
    SpecInsn(0x60A62, (0xBF08,), "it eq"),
    SpecInsn(0x60A64, (0xF109, 0x0901), "add.w r9, r9, #1"),
    SpecInsn(0x60A68, (0xF108, 0x0801), "add.w r8, r8, #1"),
    SpecInsn(0x60A6C, (0xE7E4,), "b 0x60a38"),
    SpecInsn(0x60A6E, (0xF1B8, 0x0F00), "cmp.w r8, #0"),
    SpecInsn(0x60A72, (0xD105,), "bne 0x60a80"),
    SpecInsn(0x60A74, (0x2302,), "movs r3, #2"),
    SpecInsn(0x60A76, (0xF04F, 0x0B0C), "mov.w r11, #12"),
    SpecInsn(0x60A7A, (0x2001,), "movs r0, #1"),
    SpecInsn(0x60A7C, (0x4682,), "mov r10, r0"),
    SpecInsn(0x60A7E, (0x4681,), "mov r9, r0"),
)


class DecodeError(ValueError):
    pass


@dataclass(frozen=True)
class Insn:
    addr: int
    size: int
    halfwords: tuple[int, ...]
    op: str
    operands: tuple
    text: str
    target: int | None = None


COND_NAMES = (
    "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
    "hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
)


def reg_name(n: int) -> str:
    if n == 12:
        return "ip"
    if n == 13:
        return "sp"
    if n == 14:
        return "lr"
    if n == 15:
        return "pc"
    if 0 <= n <= 12:
        return f"r{n}"
    raise DecodeError(f"bad register {n}")


def imm_text(value: int) -> str:
    return f"#{value}" if value <= 15 else f"#0x{value:x}"


def sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def thumb_expand_imm(imm12: int) -> int:
    """Decode a Thumb-2 modified immediate (ThumbExpandImm)."""
    imm12 &= 0xFFF
    if ((imm12 >> 10) & 3) == 0:
        mode = (imm12 >> 8) & 3
        imm8 = imm12 & 0xFF
        if mode == 0:
            return imm8
        if mode == 1:
            return (imm8 << 16) | imm8
        if mode == 2:
            return (imm8 << 24) | (imm8 << 8)
        return (imm8 << 24) | (imm8 << 16) | (imm8 << 8) | imm8
    unrotated = 0x80 | (imm12 & 0x7F)
    rotation = (imm12 >> 7) & 0x1F
    return ((unrotated >> rotation) | (unrotated << (32 - rotation))) & 0xFFFFFFFF


def decode_thumb2_at(code: bytes, base_va: int, pc: int) -> Insn:
    """Decode one of the 16-bit/32-bit Thumb-2 forms used by the patch."""
    off = pc - base_va
    if off < 0 or off + 2 > len(code):
        raise DecodeError(f"fetch outside patch at {pc:#x}")
    h1 = struct.unpack_from("<H", code, off)[0]
    is_32bit = (h1 & 0xF800) in (0xE800, 0xF000, 0xF800)
    if is_32bit:
        if off + 4 > len(code):
            raise DecodeError(f"truncated 32-bit instruction at {pc:#x}")
        h2 = struct.unpack_from("<H", code, off + 2)[0]
        hws = (h1, h2)
        addr = pc
        if (h1 & 0xFFF0) == 0xF810 and (h2 & 0xF0C0) == 0:
            rn = h1 & 0xF
            rt = (h2 >> 8) & 0xF
            imm2 = (h2 >> 4) & 0x3
            rm = h2 & 0xF
            shift = "" if imm2 == 0 else f", lsl #{imm2}"
            text = f"ldrb.w {reg_name(rt)}, [{reg_name(rn)}, {reg_name(rm)}{shift}]"
            return Insn(addr, 4, hws, "ldrb", (rt, rn, rm, imm2), text)
        if (h1 & 0xF800) == 0xF000 and ((h1 >> 9) & 1) == 0 and (h2 & 0x8000) == 0:
            i = (h1 >> 10) & 1
            op4 = (h1 >> 5) & 0xF
            setflags = (h1 >> 4) & 1
            rn = h1 & 0xF
            imm3 = (h2 >> 12) & 0x7
            rd = (h2 >> 8) & 0xF
            imm8 = h2 & 0xFF
            imm = thumb_expand_imm((i << 11) | (imm3 << 8) | imm8)
            if op4 == 2 and rn == 15 and setflags == 0:
                text = f"mov.w {reg_name(rd)}, {imm_text(imm)}"
                return Insn(addr, 4, hws, "mov_imm", (rd, imm), text)
            if op4 == 8 and setflags == 0:
                text = f"add.w {reg_name(rd)}, {reg_name(rn)}, {imm_text(imm)}"
                return Insn(addr, 4, hws, "add_imm", (rd, rn, imm), text)
            if op4 == 13 and setflags == 0:
                text = f"sub.w {reg_name(rd)}, {reg_name(rn)}, {imm_text(imm)}"
                return Insn(addr, 4, hws, "sub_imm", (rd, rn, imm), text)
            if op4 == 13 and setflags == 1 and rd == 15:
                text = f"cmp.w {reg_name(rn)}, {imm_text(imm)}"
                return Insn(addr, 4, hws, "cmp_imm", (rn, imm), text)
            raise DecodeError(
                f"unsupported modified-immediate form at {pc:#x}: "
                f"op={op4} S={setflags} rn={rn} rd={rd}"
            )
        raise DecodeError(f"unsupported 32-bit encoding {h1:04x} {h2:04x} at {pc:#x}")

    hws = (h1,)
    if (h1 & 0xFF00) == 0x4600:
        d = (h1 >> 7) & 1
        rm = (h1 >> 3) & 0xF
        rd = (h1 & 0x7) | (d << 3)
        return Insn(pc, 2, hws, "mov", (rd, rm), f"mov {reg_name(rd)}, {reg_name(rm)}")
    if (h1 & 0xF500) == 0xB100:
        is_nz = (h1 >> 11) & 1
        i = (h1 >> 9) & 1
        imm5 = (h1 >> 3) & 0x1F
        rn = h1 & 0x7
        target = pc + 4 + 2 * ((i << 5) | imm5)
        op = "cbnz" if is_nz else "cbz"
        text = f"{op} {reg_name(rn)}, 0x{target:x}"
        return Insn(pc, 2, hws, op, (rn, target), text, target)
    if (h1 & 0xF800) == 0x2800:
        rn = (h1 >> 8) & 0x7
        imm = h1 & 0xFF
        return Insn(pc, 2, hws, "cmp_imm", (rn, imm),
                    f"cmp {reg_name(rn)}, {imm_text(imm)}")
    if (h1 & 0xF000) == 0xD000:
        cond = (h1 >> 8) & 0xF
        if cond >= 14:
            raise DecodeError(f"reserved conditional branch condition at {pc:#x}")
        imm8 = h1 & 0xFF
        target = pc + 4 + 2 * sign_extend(imm8, 8)
        text = f"b{COND_NAMES[cond]} 0x{target:x}"
        return Insn(pc, 2, hws, "bcond", (cond, target), text, target)
    if (h1 & 0xF800) == 0xE000:
        imm11 = h1 & 0x7FF
        target = pc + 4 + 2 * sign_extend(imm11, 11)
        return Insn(pc, 2, hws, "b", (target,), f"b 0x{target:x}", target)
    if (h1 & 0xF800) == 0x3000:
        rd = (h1 >> 8) & 0x7
        imm = h1 & 0xFF
        return Insn(pc, 2, hws, "adds_imm", (rd, imm),
                    f"adds {reg_name(rd)}, {imm_text(imm)}")
    if (h1 & 0xFF00) == 0xBF00:
        firstcond = (h1 >> 4) & 0xF
        mask = h1 & 0xF
        if mask != 0x8 or firstcond >= 14:
            raise DecodeError(f"unsupported IT mask at {pc:#x}: {h1:04x}")
        return Insn(pc, 2, hws, "it", (firstcond,), f"it {COND_NAMES[firstcond]}")
    if (h1 & 0xF800) == 0x2000:
        rd = (h1 >> 8) & 0x7
        imm = h1 & 0xFF
        return Insn(pc, 2, hws, "movs_imm", (rd, imm),
                    f"movs {reg_name(rd)}, {imm_text(imm)}")
    raise DecodeError(f"unsupported 16-bit encoding {h1:04x} at {pc:#x}")


def build_patch_bytes() -> bytes:
    out = bytearray()
    expected_addr = PATCH_VA
    for spec in PATCH_SPEC:
        if spec.addr != expected_addr:
            raise AssertionError(
                f"patch spec address gap: expected {expected_addr:#x}, got {spec.addr:#x}"
            )
        raw = struct.pack("<" + "H" * len(spec.halfwords), *spec.halfwords)
        out += raw
        expected_addr += len(raw)
    if expected_addr != PATCH_END or len(out) != PATCH_LEN:
        raise AssertionError("patch spec length mismatch")
    return bytes(out)


def decode_and_verify_patch(code: bytes) -> dict[int, Insn]:
    decoded: dict[int, Insn] = {}
    pc = PATCH_VA
    for spec in PATCH_SPEC:
        insn = decode_thumb2_at(code, PATCH_VA, pc)
        if insn.addr != spec.addr or insn.halfwords != spec.halfwords:
            raise AssertionError(f"encoding mismatch at {pc:#x}")
        if insn.size != 2 * len(spec.halfwords) or insn.text != spec.asm:
            raise AssertionError(f"disassembly mismatch at {pc:#x}")
        decoded[pc] = insn
        pc += insn.size
    if pc != PATCH_END or len(decoded) != len(PATCH_SPEC):
        raise AssertionError("not every patch instruction was decoded")
    return decoded


@dataclass
class CpuState:
    regs: list[int]
    mem: dict[int, int]
    n: bool = False
    z: bool = False
    c: bool = False
    v: bool = False
    it_cond: int | None = None
    steps: int = 0


def cond_holds(cond: int, state: CpuState) -> bool:
    table = (
        state.z, not state.z, state.c, not state.c, state.n, not state.n,
        state.v, not state.v, state.c and not state.z,
        (not state.c) or state.z, state.n == state.v, state.n != state.v,
        (not state.z) and (state.n == state.v), state.z or (state.n != state.v),
        True, False,
    )
    return table[cond] if 0 <= cond < len(table) else False


def set_sub_flags(state: CpuState, a: int, b: int) -> int:
    a &= 0xFFFFFFFF
    b &= 0xFFFFFFFF
    res = (a - b) & 0xFFFFFFFF
    state.n = bool(res & 0x80000000)
    state.z = res == 0
    state.c = a >= b
    state.v = bool(((a ^ b) & (a ^ res)) & 0x80000000)
    return res


def set_add_flags(state: CpuState, a: int, b: int) -> int:
    a &= 0xFFFFFFFF
    b &= 0xFFFFFFFF
    res = (a + b) & 0xFFFFFFFF
    state.n = bool(res & 0x80000000)
    state.z = res == 0
    state.c = (a + b) > 0xFFFFFFFF
    state.v = bool((~(a ^ b) & (a ^ res)) & 0x80000000)
    return res


def emulate(decoded: dict[int, Insn], text: str | None) -> tuple[CpuState, list[int]]:
    """Concrete emulator for the decoded patch entry paths."""
    regs = [0] * 16
    mem: dict[int, int] = {}
    if text is not None:
        ptr = 0x10000000
        regs[4] = ptr
        for i, byte in enumerate(text.encode("ascii") + b"\0"):
            mem[ptr + i] = byte
    state = CpuState(regs=regs, mem=mem)
    pc = PATCH_VA
    path: list[int] = []
    while pc != PATCH_EXIT:
        if pc not in decoded or len(path) > 512:
            raise AssertionError(f"emulator failed to terminate for r4={text!r}")
        insn = decoded[pc]
        path.append(pc)
        state.steps += 1
        regs[15] = (pc + 4) & 0xFFFFFFFF
        run = True
        if state.it_cond is not None:
            run = cond_holds(state.it_cond, state)
            state.it_cond = None
        next_pc = pc + insn.size
        if run:
            op, operands = insn.op, insn.operands
            if op == "mov":
                rd, rm = operands
                regs[rd] = regs[rm]
            elif op == "cbz":
                rn, target = operands
                if regs[rn] == 0:
                    next_pc = target
            elif op == "cbnz":
                rn, target = operands
                if regs[rn] != 0:
                    next_pc = target
            elif op == "ldrb":
                rt, rn, rm, imm2 = operands
                addr = (regs[rn] + (regs[rm] << imm2)) & 0xFFFFFFFF
                if addr not in state.mem:
                    raise AssertionError(f"emulator read unmapped byte at {addr:#x}")
                regs[rt] = state.mem[addr]
            elif op == "mov_imm":
                regs[operands[0]] = operands[1] & 0xFFFFFFFF
            elif op == "sub_imm":
                rd, rn, imm = operands
                regs[rd] = (regs[rn] - imm) & 0xFFFFFFFF
            elif op == "cmp_imm":
                rn, imm = operands
                set_sub_flags(state, regs[rn], imm)
            elif op == "add_imm":
                rd, rn, imm = operands
                regs[rd] = (regs[rn] + imm) & 0xFFFFFFFF
            elif op == "b":
                next_pc = operands[0]
            elif op == "bcond":
                cond, target = operands
                if cond_holds(cond, state):
                    next_pc = target
            elif op == "adds_imm":
                rd, imm = operands
                regs[rd] = set_add_flags(state, regs[rd], imm)
            elif op == "it":
                state.it_cond = operands[0]
            elif op == "movs_imm":
                rd, imm = operands
                regs[rd] = imm & 0xFFFFFFFF
                state.n = bool(regs[rd] & 0x80000000)
                state.z = regs[rd] == 0
            else:
                raise AssertionError(f"emulator does not implement {op}")
        pc = next_pc
    return state, path


EMU_TESTS = (
    ("r4=NULL", None, (2, 12, 1, 1)),
    ('""', "", (2, 12, 1, 1)),
    ('"2026-12-27 11:08"', "2026-12-27 11:08", (2, 12, 1, 1)),
    ('"2026-12-27"', "2026-12-27", (2, 8, 0, 0)),
    ('"12:34"', "12:34", (0, 4, 1, 0)),
)


def run_emulator_tests(decoded: dict[int, Insn]) -> list[tuple[str, tuple[int, int, int, int], int]]:
    results = []
    for label, text, expected in EMU_TESTS:
        state, _path = emulate(decoded, text)
        got = (state.regs[3], state.regs[11], state.regs[10], state.regs[9])
        if got != expected or state.it_cond is not None:
            raise AssertionError(f"emulator {label}: got {got}, expected {expected}")
        results.append((label, got, state.steps))
    return results


# ---- Manifest and small utilities ----

# Complete ordered payload selection, embedded so builds never depend on an
# extraction directory.  Each line is: mode uid gid relative-path.
PAYLOAD_MANIFEST_TEXT = '0755 0 2000 system/bin/mm-qcamera-daemon\n0644 0 0 system/lib/hw/camera.msm8974.so\n0644 0 0 system/lib/libchromatix_imx214_liveshot.so\n0644 0 0 system/lib/libchromatix_imx219_liveshot.so\n0644 0 0 system/lib/libchromatix_imx225_liveshot.so\n0644 0 0 system/lib/libchromatix_imx226_liveshot.so\n0644 0 0 system/lib/libchromatix_s5k3m2_liveshot.so\n0644 0 0 system/lib/libmm-qcamera.so\n0644 0 0 system/lib/libmmcamera_interface.so\n0644 0 0 system/lib/libmmjpeg_interface.so\n0644 0 0 system/lib/modules/pronto/pronto_wlan.ko\n0644 0 0 system/lib/modules/radio-iris-transport.ko\n0644 0 0 system/lib/modules/scsi_wait_scan.ko\n0644 0 0 system/vendor/lib/libactuator_ak7345.so\n0644 0 0 system/vendor/lib/libactuator_ak7345_camcorder.so\n0644 0 0 system/vendor/lib/libactuator_ak7345_camera.so\n0644 0 0 system/vendor/lib/libactuator_bu6313.so\n0644 0 0 system/vendor/lib/libactuator_bu6313_camcorder.so\n0644 0 0 system/vendor/lib/libactuator_bu6313_camera.so\n0644 0 0 system/vendor/lib/libactuator_lc8214.so\n0644 0 0 system/vendor/lib/libactuator_lc8214_camcorder.so\n0644 0 0 system/vendor/lib/libactuator_lc8214_camera.so\n0644 0 0 system/vendor/lib/libchromatix_imx132_default_video.so\n0644 0 0 system/vendor/lib/libchromatix_imx132_liveshot.so\n0644 0 0 system/vendor/lib/libchromatix_imx132_preview.so\n0644 0 0 system/vendor/lib/libchromatix_imx132_snapshot.so\n0644 0 0 system/vendor/lib/libchromatix_imx214_default_video.so\n0644 0 0 system/vendor/lib/libchromatix_imx214_hfr_120.so\n0644 0 0 system/vendor/lib/libchromatix_imx214_preview.so\n0644 0 0 system/vendor/lib/libchromatix_imx214_snapshot.so\n0644 0 0 system/vendor/lib/libchromatix_imx214_snapshot_hdr.so\n0644 0 0 system/vendor/lib/libchromatix_imx214_snapshot_w.so\n0644 0 0 system/vendor/lib/libchromatix_imx214_video_hdr.so\n0644 0 0 system/vendor/lib/libchromatix_imx214_video_hdr_uhd.so\n0644 0 0 system/vendor/lib/libchromatix_imx214_video_uhd.so\n0644 0 0 system/vendor/lib/libchromatix_imx215_common.so\n0644 0 0 system/vendor/lib/libchromatix_imx215_snapshot.so\n0644 0 0 system/vendor/lib/libchromatix_imx215_snapshot_w.so\n0644 0 0 system/vendor/lib/libchromatix_imx219_default_video.so\n0644 0 0 system/vendor/lib/libchromatix_imx219_preview.so\n0644 0 0 system/vendor/lib/libchromatix_imx219_snapshot.so\n0644 0 0 system/vendor/lib/libchromatix_imx224_common.so\n0644 0 0 system/vendor/lib/libchromatix_imx224_default_video.so\n0644 0 0 system/vendor/lib/libchromatix_imx224_hfr_120.so\n0644 0 0 system/vendor/lib/libchromatix_imx224_preview.so\n0644 0 0 system/vendor/lib/libchromatix_imx224_snapshot.so\n0644 0 0 system/vendor/lib/libchromatix_imx224_snapshot_hdr.so\n0644 0 0 system/vendor/lib/libchromatix_imx224_snapshot_w.so\n0644 0 0 system/vendor/lib/libchromatix_imx224_video_hdr.so\n0644 0 0 system/vendor/lib/libchromatix_imx224_video_hdr_uhd.so\n0644 0 0 system/vendor/lib/libchromatix_imx224_video_uhd.so\n0644 0 0 system/vendor/lib/libchromatix_imx225_common.so\n0644 0 0 system/vendor/lib/libchromatix_imx225_default_video.so\n0644 0 0 system/vendor/lib/libchromatix_imx225_hfr_120.so\n0644 0 0 system/vendor/lib/libchromatix_imx225_preview.so\n0644 0 0 system/vendor/lib/libchromatix_imx225_snapshot.so\n0644 0 0 system/vendor/lib/libchromatix_imx225_snapshot_hdr.so\n0644 0 0 system/vendor/lib/libchromatix_imx225_snapshot_w.so\n0644 0 0 system/vendor/lib/libchromatix_imx225_video_hdr.so\n0644 0 0 system/vendor/lib/libchromatix_imx225_video_hdr_uhd.so\n0644 0 0 system/vendor/lib/libchromatix_imx225_video_uhd.so\n0644 0 0 system/vendor/lib/libchromatix_imx226_common.so\n0644 0 0 system/vendor/lib/libchromatix_imx226_default_video.so\n0644 0 0 system/vendor/lib/libchromatix_imx226_hfr_120.so\n0644 0 0 system/vendor/lib/libchromatix_imx226_preview.so\n0644 0 0 system/vendor/lib/libchromatix_imx226_snapshot.so\n0644 0 0 system/vendor/lib/libchromatix_imx226_snapshot_hdr.so\n0644 0 0 system/vendor/lib/libchromatix_imx226_snapshot_w.so\n0644 0 0 system/vendor/lib/libchromatix_imx226_video_hdr.so\n0644 0 0 system/vendor/lib/libchromatix_imx226_video_hdr_uhd.so\n0644 0 0 system/vendor/lib/libchromatix_imx226_video_uhd.so\n0644 0 0 system/vendor/lib/libchromatix_ov4689_common.so\n0644 0 0 system/vendor/lib/libchromatix_ov4689_default_video.so\n0644 0 0 system/vendor/lib/libchromatix_ov4689_hfr.so\n0644 0 0 system/vendor/lib/libchromatix_ov4689_liveshot.so\n0644 0 0 system/vendor/lib/libchromatix_ov4689_preview.so\n0644 0 0 system/vendor/lib/libchromatix_ov4689_zsl.so\n0644 0 0 system/vendor/lib/libchromatix_s5k3m2_common.so\n0644 0 0 system/vendor/lib/libchromatix_s5k3m2_default_video.so\n0644 0 0 system/vendor/lib/libchromatix_s5k3m2_hfr_120fps.so\n0644 0 0 system/vendor/lib/libchromatix_s5k3m2_preview.so\n0644 0 0 system/vendor/lib/libchromatix_s5k3m2_snapshot.so\n0644 0 0 system/vendor/lib/libchromatix_s5k3m2_snapshot_hdr.so\n0644 0 0 system/vendor/lib/libchromatix_s5k3m2_snapshot_w.so\n0644 0 0 system/vendor/lib/libchromatix_s5k3m2_video_hdr.so\n0644 0 0 system/vendor/lib/libchromatix_s5k3m2_video_hdr_uhd.so\n0644 0 0 system/vendor/lib/libchromatix_s5k3m2_video_uhd.so\n0644 0 0 system/vendor/lib/libmmcamera2_c2d_module.so\n0644 0 0 system/vendor/lib/libmmcamera2_cpp_module.so\n0644 0 0 system/vendor/lib/libmmcamera2_frame_algorithm.so\n0644 0 0 system/vendor/lib/libmmcamera2_iface_modules.so\n0644 0 0 system/vendor/lib/libmmcamera2_imglib_modules.so\n0644 0 0 system/vendor/lib/libmmcamera2_isp_modules.so\n0644 0 0 system/vendor/lib/libmmcamera2_pproc_modules.so\n0644 0 0 system/vendor/lib/libmmcamera2_q3a_special.so\n0644 0 0 system/vendor/lib/libmmcamera2_sensor_modules.so\n0644 0 0 system/vendor/lib/libmmcamera2_stats_algorithm.so\n0644 0 0 system/vendor/lib/libmmcamera2_stats_modules.so\n0644 0 0 system/vendor/lib/libmmcamera2_vpe_module.so\n0644 0 0 system/vendor/lib/libmmcamera_hdr_gb_lib.so\n0644 0 0 system/vendor/lib/libmmcamera_hdr_lib.so\n0644 0 0 system/vendor/lib/libmmcamera_imx132.so\n0644 0 0 system/vendor/lib/libmmcamera_imx134.so\n0644 0 0 system/vendor/lib/libmmcamera_imx135.so\n0644 0 0 system/vendor/lib/libmmcamera_imx214.so\n0644 0 0 system/vendor/lib/libmmcamera_imx215.so\n0644 0 0 system/vendor/lib/libmmcamera_imx219.so\n0644 0 0 system/vendor/lib/libmmcamera_imx224.so\n0644 0 0 system/vendor/lib/libmmcamera_imx225.so\n0644 0 0 system/vendor/lib/libmmcamera_imx226.so\n0644 0 0 system/vendor/lib/libmmcamera_ofilm_oty5f03_eeprom.so\n0644 0 0 system/vendor/lib/libmmcamera_ov4689.so\n0644 0 0 system/vendor/lib/libmmcamera_s5k3m2.so\n0644 0 0 system/vendor/lib/libmmcamera_sunny_p12v01m_eeprom.so\n0644 0 0 system/vendor/lib/libmmcamera_sunny_p5v23c_eeprom.so\n0644 0 0 system/vendor/lib/libmmcamera_sunny_q8v18a_eeprom.so\n0644 0 0 system/vendor/lib/libmmcamera_tintless_algo.so\n0644 0 0 system/vendor/lib/libmmcamera_tintless_bg_pca_algo.so\n0644 0 0 system/vendor/lib/libmmcamera_tuning.so\n0644 0 0 system/vendor/lib/libmmcamera_wavelet_lib.so\n0644 0 0 system/vendor/lib/libmmcamera_x4_s5k3m2_eeprom.so\n0644 0 0 system/vendor/lib/libmmcamera_x5_imx214_eeprom.so\n0644 0 0 system/vendor/lib/libmmjpeg.so\n0644 0 0 system/vendor/lib/liboemcamera.so\n'
EXPECTED_PAYLOAD_COUNT = 124
EXPECTED_OTHER_COUNT = 123
EXPECTED_MANIFEST_SHA256 = "5cc88c391853ca40bc76444452855fb9762602d7931d77c93f5bee54b9690925"
CAMERA_REL = "system/lib/hw/camera.msm8974.so"

PERMANENT_BOOT_SIZE = 11_827_200
PERMANENT_BOOT_PAGES = 5_775
PERMANENT_BOOT_SHA256 = "e58c61e9d7d01cea9fe948119ff05bd448cfe8cf287394246de04cd71885df1d"
PERMANENT_INIT_SHA256 = "3ae037c30c87485504e281ce9b140976a0c33c1e1357c01e478e657d8e7942a3"
ZIP_TIMESTAMP = (2026, 1, 1, 0, 0, 0)
RAMDISK_LIMIT = 14 * 1024 * 1024
FASTBOOT_ZIP_NAME = "MIUI_V5_KXDCNBH34.0_CameraFix_Fastboot_Patch.zip"
RECOVERY_ZIP_NAME = "MIUI_V5_KXDCNBH34.0_CameraFix_Recovery_Patch.zip"


@dataclass(frozen=True)
class PayloadFile:
    mode: int
    uid: int
    gid: int
    rel: str
    data: bytes

    @property
    def size(self) -> int:
        return len(self.data)


@dataclass(frozen=True)
class ZipItem:
    name: str
    data: bytes
    mode: int


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def replace_once(data: bytes, old: bytes, new: bytes, label: str) -> bytes:
    count = data.count(old)
    if count != 1:
        raise AssertionError(f"{label}: expected one match, found {count}")
    return data.replace(old, new, 1)


def safe_relative_path(rel: str) -> str:
    if not rel or not rel.isascii() or "\\" in rel or any(ch.isspace() for ch in rel):
        raise AssertionError(f"unsafe relative path: {rel!r}")
    parsed = PurePosixPath(rel)
    if (
        parsed.is_absolute() or parsed.as_posix() != rel
        or any(part in ("", ".", "..") for part in parsed.parts)
    ):
        raise AssertionError(f"unsafe relative path: {rel!r}")
    return rel


def read_verified(path: Path, expected_size: int, expected_sha256: str, label: str) -> bytes:
    data = path.read_bytes()
    if len(data) != expected_size:
        raise AssertionError(f"{label}: size {len(data)} != {expected_size}")
    actual = sha256(data)
    if actual != expected_sha256:
        raise AssertionError(f"{label}: SHA-256 {actual} != {expected_sha256}")
    return data


def load_payload(v6_dir: Path, camera_bytes: bytes) -> tuple[list[PayloadFile], bytes]:
    if len(camera_bytes) != CAMERA_SIZE or sha256(camera_bytes) != CAMERA_SHA256:
        raise AssertionError("watermark-patched camera HAL identity mismatch")
    raw = PAYLOAD_MANIFEST_TEXT.encode("ascii")
    if b"\r" in raw or b"\x00" in raw:
        raise AssertionError("payload manifest has CR or NUL bytes")
    lines = raw.decode("ascii").splitlines()
    if len(lines) != EXPECTED_PAYLOAD_COUNT:
        raise AssertionError(f"manifest entry count {len(lines)} != {EXPECTED_PAYLOAD_COUNT}")
    rows: list[tuple[int, int, int, str]] = []
    seen: set[str] = set()
    for number, line in enumerate(lines, 1):
        parts = line.split(" ")
        if len(parts) != 4:
            raise AssertionError(f"manifest line {number}: expected four fields")
        mode_text, uid_text, gid_text, rel = parts
        if re.fullmatch(r"[0-7]{4}", mode_text) is None:
            raise AssertionError(f"manifest line {number}: invalid mode")
        if re.fullmatch(r"[0-9]+", uid_text) is None or re.fullmatch(r"[0-9]+", gid_text) is None:
            raise AssertionError(f"manifest line {number}: invalid uid/gid")
        mode, uid, gid = int(mode_text, 8), int(uid_text), int(gid_text)
        if uid > 0xFFFFFFFF or gid > 0xFFFFFFFF:
            raise AssertionError(f"manifest line {number}: value out of range")
        if rel != safe_relative_path(rel) or PurePosixPath(rel).parts[0] != "system":
            raise AssertionError(f"manifest line {number}: path is not under system/: {rel!r}")
        if rel in seen:
            raise AssertionError(f"duplicate manifest path: {rel}")
        seen.add(rel)
        rows.append((mode, uid, gid, rel))
    if CAMERA_REL not in seen:
        raise AssertionError("manifest does not contain the camera HAL")

    v6_root = v6_dir.resolve()
    payload: list[PayloadFile] = []
    for mode, uid, gid, rel in rows:
        if rel == CAMERA_REL:
            data = camera_bytes
        else:
            source = (v6_root / rel).resolve(strict=True)
            try:
                source.relative_to(v6_root)
            except ValueError as exc:
                raise AssertionError(f"source escapes V6 tree: {rel}") from exc
            if not source.is_file():
                raise AssertionError(f"V6 source is not a regular file: {rel}")
            data = source.read_bytes()
        payload.append(PayloadFile(mode, uid, gid, rel, data))

    if len(payload) != EXPECTED_PAYLOAD_COUNT:
        raise AssertionError("loaded payload count mismatch")
    if sum(entry.rel != CAMERA_REL for entry in payload) != EXPECTED_OTHER_COUNT:
        raise AssertionError("V6 payload count mismatch")
    manifest_bytes = "".join(
        f"{entry.mode:04o} {entry.uid} {entry.gid} {entry.size} {entry.rel}\n"
        for entry in payload
    ).encode("ascii")
    if sha256(manifest_bytes) != EXPECTED_MANIFEST_SHA256:
        raise AssertionError("generated payload manifest SHA-256 mismatch")
    return payload, manifest_bytes


def load_source_boots(v5_dir: Path, v6_dir: Path) -> tuple[dict, dict]:
    v5 = bootimg.parse_boot_image((v5_dir / "boot.img").read_bytes())
    v6 = bootimg.parse_boot_image((v6_dir / "boot.img").read_bytes())
    for label, header in (("V5", v5), ("V6", v6)):
        if header["page_size"] != bootimg.PAGE:
            raise AssertionError(f"{label}: unexpected page size")
        if header["kernel_addr"] != bootimg.KERNEL_ADDR or header["ramdisk_addr"] != bootimg.RAMDISK_ADDR:
            raise AssertionError(f"{label}: unexpected load addresses")
        if header["second_addr"] != bootimg.SECOND_ADDR or header["tags_addr"] != bootimg.TAGS_ADDR:
            raise AssertionError(f"{label}: unexpected secondary/tags addresses")
        if header["second_size"] != 0 or header["unused"] != 0:
            raise AssertionError(f"{label}: unexpected second/unused size")
        if header["name"] != b"\0" * 16 or header["extra_cmdline"] != b"\0" * 1024:
            raise AssertionError(f"{label}: unexpected name/extra cmdline")
        if header["cmdline_raw"] != bootimg.CMD_LINE + b"\0" * (512 - len(bootimg.CMD_LINE)):
            raise AssertionError(f"{label}: unexpected cmdline")
        if header["computed_end"] != header["file_size"] or not header["padding_zero"]:
            raise AssertionError(f"{label}: unexpected trailing bytes")
        if header["id"][20:] != b"\0" * 12:
            raise AssertionError(f"{label}: boot id has nonzero tail")
    return v5, v6


# ---- Camera HAL patch application ----


def build_patched_camera(v6_dir: Path) -> tuple[bytes, bytes, bytes, int, list[Insn]]:
    camera_path = v6_dir / CAMERA_REL
    source = camera_path.read_bytes()
    if len(source) != V6_CAMERA_SIZE or sha256(source) != V6_CAMERA_SHA256:
        raise AssertionError("V6 camera.msm8974.so identity mismatch")
    elf = elf_parser.ELF(camera_path)
    matches = [
        ph for ph in elf.phdrs
        if ph["type"] == 1 and ph["vaddr"] <= PATCH_VA
        and PATCH_VA + PATCH_LEN <= ph["vaddr"] + ph["filesz"]
    ]
    if len(matches) != 1:
        raise AssertionError(f"VA range {PATCH_VA:#x}..{PATCH_END:#x} matched {len(matches)} PT_LOADs")
    file_off = matches[0]["offset"] + PATCH_VA - matches[0]["vaddr"]
    if file_off != PATCH_VA:
        raise AssertionError(
            f"V6 ELF maps VA {PATCH_VA:#x} to file offset {file_off:#x}"
        )
    original_region = source[file_off:file_off + PATCH_LEN]
    expected_original = bytes.fromhex(EXPECTED_ORIGINAL_HEX)
    if len(expected_original) != PATCH_LEN:
        raise AssertionError("hardcoded original region length is not 76")
    if original_region != expected_original:
        raise AssertionError("V6 original bytes at 0x60a34..0x60a7f do not match")
    if sha256(original_region) != EXPECTED_ORIGINAL_SHA256:
        raise AssertionError("V6 original region SHA-256 mismatch")

    patch_bytes = build_patch_bytes()
    if len(patch_bytes) != PATCH_LEN:
        raise AssertionError("built patch is not 76 bytes")
    patched = source[:file_off] + patch_bytes + source[file_off + PATCH_LEN:]
    if len(patched) != len(source):
        raise AssertionError("patched camera size changed")
    if patched[:file_off] != source[:file_off] or patched[file_off + PATCH_LEN:] != source[file_off + PATCH_LEN:]:
        raise AssertionError("camera bytes changed outside the patch region")
    diff = [i for i, (a, b) in enumerate(zip(source, patched)) if a != b]
    if not diff or min(diff) < file_off or max(diff) >= file_off + PATCH_LEN:
        raise AssertionError("camera differences escape the 76-byte patch region")
    if patched[file_off:file_off + PATCH_LEN] != patch_bytes:
        raise AssertionError("patched region does not equal patch bytes")
    if len(patched) != CAMERA_SIZE or sha256(patched) != CAMERA_SHA256:
        raise AssertionError("patched camera.msm8974.so SHA-256 mismatch")

    decoded = decode_and_verify_patch(patched[file_off:file_off + PATCH_LEN])
    return source, patched, patch_bytes, file_off, list(decoded.values())


# ---- Ramdisk init scripts and payload scripts ----

BU63163_LINE = (
    b"    chown system system "
    b"/sys/devices/fda0c000.qcom,cci/1c.qcom,actuator/bu63163\n"
)
CHOWN_OLD = b"    chown system system /sys/bus/i2c/devices/2-004b/hover_from_flash\n"
SECCHECK_OLD = (
    b"service security-check1 /sbin/security_boot_check system\n"
    b"    class core\n"
    b"    oneshot\n"
)
SECCHECK_NEW = SECCHECK_OLD + b"    disabled\n"
MDPCOMP_OLD = b"on boot\n"
MDPCOMP_PERMANENT_NEW = (
    b"on boot\n"
    b"    setprop persist.hwc.mdpcomp.enable false\n"
    b"    setprop debug.mdpcomp.maxlayer 0\n"
)
MDPCOMP_NEW = MDPCOMP_PERMANENT_NEW + b"    start camfix_reboot\n"
POSTFS_OLD = b"    chmod 0660 /dev/sysmatdrv\n\non boot\n"
POSTFS_NEW = (
    b"    chmod 0660 /dev/sysmatdrv\n"
    b"    exec /system/bin/sh /sbin/patch_camfix.sh\n\non boot\n"
)
CAMFIX_SERVICE = (
    b"\n"
    b"service camfix_reboot /system/bin/sh /sbin/reboot_camfix.sh\n"
    b"    user root\n"
    b"    group root\n"
    b"    oneshot\n"
    b"    disabled\n"
)


def patch_permanent_init_rc(original: bytes) -> bytes:
    if b"\r" in original or not original.endswith(b"\n"):
        raise AssertionError("unexpected V5 init.target.rc line endings")
    out = replace_once(original, CHOWN_OLD, CHOWN_OLD + BU63163_LINE, "bu63163 chown")
    out = replace_once(out, SECCHECK_OLD, SECCHECK_NEW, "security-check1")
    out = replace_once(out, MDPCOMP_OLD, MDPCOMP_PERMANENT_NEW, "MDP composition properties")
    return out


def patch_init_rc(original: bytes) -> bytes:
    if b"\r" in original or not original.endswith(b"\n"):
        raise AssertionError("unexpected V5 init.target.rc line endings")
    out = replace_once(original, CHOWN_OLD, CHOWN_OLD + BU63163_LINE, "bu63163 chown")
    out = replace_once(out, SECCHECK_OLD, SECCHECK_NEW, "security-check1")
    out = replace_once(out, POSTFS_OLD, POSTFS_NEW, "camfix patch exec")
    out = replace_once(out, MDPCOMP_OLD, MDPCOMP_NEW, "MDP composition properties")
    out += CAMFIX_SERVICE
    if b"\r" in out:
        raise AssertionError("patched init.target.rc contains CR")
    for required in (BU63163_LINE, SECCHECK_NEW, POSTFS_NEW, MDPCOMP_NEW, CAMFIX_SERVICE):
        if out.count(required) != 1:
            raise AssertionError(f"patched init.target.rc is missing unique {required!r}")
    if out.count(b"start camfix_reboot\n") != 1 or out.count(b"service camfix_reboot ") != 1:
        raise AssertionError("camfix_reboot wiring count mismatch")
    reverse = out[:-len(CAMFIX_SERVICE)]
    reverse = replace_once(reverse, MDPCOMP_NEW, MDPCOMP_OLD, "MDP reverse")
    reverse = replace_once(reverse, POSTFS_NEW, POSTFS_OLD, "post-fs reverse")
    reverse = replace_once(reverse, SECCHECK_NEW, SECCHECK_OLD, "security-check reverse")
    reverse = replace_once(reverse, CHOWN_OLD + BU63163_LINE, CHOWN_OLD, "bu63163 reverse")
    if reverse != original:
        raise AssertionError("init.target.rc reverse reconstruction failed")
    return out


PATCH_CAMFIX_TEXT = """#!/system/bin/sh
PATH=/system/bin:/system/xbin:/sbin:$PATH
PROP=/system/build.prop
MANIFEST=/patch/manifest.txt
LOG=/cache/camfix_patch.log
FLAG=/dev/.camfix_reboot
SUCCESS=0
SYSTEM_RW=0
COUNT=0

finish() {
    if [ "$SUCCESS" = "1" ]; then
        echo bootloader > "$FLAG"
    else
        echo normal > "$FLAG"
    fi
    chmod 0644 "$FLAG" 2>/dev/null
    if [ "$SYSTEM_RW" = "1" ]; then
        /system/bin/busybox mount -o ro,remount /system 2>/dev/null || mount -o ro,remount /system 2>/dev/null
    fi
    sync
    exit 0
}
trap finish 0

fail() {
    echo "CAMFIX_PATCH_FAIL $1" > "$LOG" 2>/dev/null
    chmod 0644 "$LOG" 2>/dev/null
    exit 1
}

VERSION_OK=0
if [ -r "$PROP" ]; then
    while IFS= read -r line; do
        if [ "$line" = "ro.build.version.incremental=KXDCNBH34.0" ]; then
            VERSION_OK=1
        fi
    done < "$PROP"
fi
[ "$VERSION_OK" = "1" ] || fail version

[ -r "$MANIFEST" ] || fail manifest

if ! /system/bin/busybox mount -o rw,remount /system 2>/dev/null; then
    mount -o rw,remount /system 2>/dev/null || fail remount_rw
fi
SYSTEM_RW=1

while IFS=' ' read -r mode uid gid size rel; do
    [ -n "$mode" ] || fail manifest_line
    case "$rel" in
        system/*) ;;
        *) fail manifest_path ;;
    esac
    case "/$rel/" in
        */../*|*/./*) fail manifest_path ;;
    esac
    src="/patch/$rel"
    dst="/$rel"
    [ -f "$src" ] || fail missing_file
    cat "$src" > "$dst" || fail write_file
    if ! chown "$uid:$gid" "$dst" 2>/dev/null; then
        chown "$uid.$gid" "$dst" || fail chown
    fi
    chmod "$mode" "$dst" || fail chmod
    if ! chcon u:object_r:system_file:s0 "$dst" 2>/dev/null; then
        toolbox chcon u:object_r:system_file:s0 "$dst" 2>/dev/null || fail chcon
    fi
    COUNT=$((COUNT + 1))
done < "$MANIFEST"

[ "$COUNT" -eq 124 ] || fail count

sync
if ! /system/bin/busybox mount -o ro,remount /system 2>/dev/null; then
    mount -o ro,remount /system 2>/dev/null || fail remount_ro
fi
SYSTEM_RW=0

echo "PATCH_OK count=124" > "$LOG" || fail log
chmod 0644 "$LOG" 2>/dev/null
echo bootloader > "$FLAG" || fail flag
chmod 0644 "$FLAG" 2>/dev/null
SUCCESS=1
exit 0
"""

REBOOT_CAMFIX_TEXT = """#!/system/bin/sh
PATH=/system/bin:/system/xbin:/sbin:$PATH
sleep 1
FLAG=/dev/.camfix_reboot
MODE=normal
if [ -r "$FLAG" ]; then
    IFS= read -r MODE < "$FLAG"
fi
if [ "$MODE" = "bootloader" ]; then
    /system/bin/setprop sys.powerctl reboot,bootloader
    /system/bin/reboot bootloader
else
    /system/bin/setprop sys.powerctl reboot
    /system/bin/reboot
fi
"""

PATCH_CAMFIX_BYTES = PATCH_CAMFIX_TEXT.replace("\r\n", "\n").encode("ascii")
REBOOT_CAMFIX_BYTES = REBOOT_CAMFIX_TEXT.replace("\r\n", "\n").encode("ascii")


def verify_ramdisk_scripts() -> None:
    for name, data in (
        ("patch_camfix.sh", PATCH_CAMFIX_BYTES),
        ("reboot_camfix.sh", REBOOT_CAMFIX_BYTES),
    ):
        if not data.startswith(b"#!/system/bin/sh\n") or not data.endswith(b"\n"):
            raise AssertionError(f"{name}: bad shebang or final newline")
        if b"\r" in data or b"\0" in data:
            raise AssertionError(f"{name}: CR or NUL present")
    for token in (b"printf", b"head", b"tar"):
        if token in PATCH_CAMFIX_BYTES:
            raise AssertionError(f"forbidden token {token!r} in patch_camfix.sh")
    for required in (
        b"ro.build.version.incremental=KXDCNBH34.0", b"/system/build.prop",
        b"/system/bin/busybox mount -o rw,remount /system", b"mount -o rw,remount /system",
        b'cat "$src" > "$dst"', b'chown "$uid:$gid" "$dst"', b'chmod "$mode" "$dst"',
        b"chcon u:object_r:system_file:s0", b'[ "$COUNT" -eq 124 ]', b"sync\n",
        b"mount -o ro,remount /system", b'echo "PATCH_OK count=124" > "$LOG"',
        b"echo bootloader > \"$FLAG\"", b"echo normal > \"$FLAG\"", b"exit 0\n",
        b"trap finish 0",
    ):
        if required not in PATCH_CAMFIX_BYTES:
            raise AssertionError(f"patch_camfix.sh missing {required!r}")
    if b"COUNT=$((COUNT + 1))" not in PATCH_CAMFIX_BYTES:
        raise AssertionError("patch_camfix.sh does not count installed files")
    for required in (
        b"sleep 1\n", b"/dev/.camfix_reboot",
        b"/system/bin/setprop sys.powerctl reboot,bootloader",
        b"/system/bin/reboot bootloader", b"/system/bin/setprop sys.powerctl reboot\n",
        b"/system/bin/reboot\n",
    ):
        if required not in REBOOT_CAMFIX_BYTES:
            raise AssertionError(f"reboot_camfix.sh missing {required!r}")


# ---- Boot image and initramfs builders ----


def build_permanent_boot(v5: dict, v6: dict) -> tuple[bytes, bytes]:
    """Build V6 kernel/QCDT + V5 ramdisk with the permanent compatibility edits."""
    orig_cpio = ramdisk.gunzip_exact(v5["sections"]["ramdisk"])
    orig_entries, consumed = ramdisk.parse_cpio(orig_cpio)
    orig_by_rel: dict[str, dict] = {}
    for entry in orig_entries:
        rel = ramdisk.norm_cpio_path(entry["name"])
        if rel in orig_by_rel:
            raise AssertionError(f"duplicate V5 CPIO path {rel}")
        orig_by_rel[rel] = entry
    if "init.target.rc" not in orig_by_rel or not stat.S_ISREG(orig_by_rel["init.target.rc"]["mode"]):
        raise AssertionError("V5 ramdisk lacks a regular init.target.rc")
    patched_init = patch_permanent_init_rc(orig_by_rel["init.target.rc"]["data"])
    if sha256(patched_init) != PERMANENT_INIT_SHA256:
        raise AssertionError("permanent init.target.rc SHA-256 mismatch")

    entries = [dict(entry) for entry in orig_entries]
    for entry in entries:
        if ramdisk.norm_cpio_path(entry["name"]) == "init.target.rc":
            entry["data"] = patched_init
            entry["size"] = len(patched_init)
    cpio_bytes = ramdisk.pack_cpio(entries)
    built_entries, built_consumed = ramdisk.parse_cpio(cpio_bytes)
    if built_consumed != len(cpio_bytes) or len(built_entries) != len(orig_entries):
        raise AssertionError("permanent ramdisk CPIO round-trip failed")
    for original, built in zip(orig_entries, built_entries):
        for key in ("name", "ino", "mode", "uid", "gid", "nlink", "mtime",
                    "devmajor", "devminor", "rdevmajor", "rdevminor", "check"):
            if original[key] != built[key]:
                raise AssertionError(f"permanent ramdisk metadata changed: {key}")
        if ramdisk.norm_cpio_path(original["name"]) == "init.target.rc":
            if built["data"] != patched_init:
                raise AssertionError("permanent init.target.rc payload mismatch")
        elif built["data"] != original["data"]:
            raise AssertionError("permanent ramdisk content changed")

    ramdisk_gz = gzip.compress(cpio_bytes, compresslevel=9, mtime=0)
    if ramdisk.gunzip_exact(ramdisk_gz) != cpio_bytes:
        raise AssertionError("permanent gzip round-trip mismatch")
    boot_image, digest = bootimg.pack_boot(
        v6["sections"]["kernel"], ramdisk_gz, v6["sections"]["dt"],
    )
    if len(boot_image) != PERMANENT_BOOT_SIZE or sha256(boot_image) != PERMANENT_BOOT_SHA256:
        raise AssertionError("permanent boot.img identity mismatch")
    built = bootimg.parse_boot_image(boot_image)
    if (
        built["computed_end"] != len(boot_image) or not built["padding_zero"]
        or built["sections"]["kernel"] != v6["sections"]["kernel"]
        or built["sections"]["dt"] != v6["sections"]["dt"]
        or built["sections"]["ramdisk"] != ramdisk_gz
        or built["sections"]["second"] != b""
        or built["id"][:20] != digest or built["id"][20:] != b"\0" * 12
    ):
        raise AssertionError("permanent boot.img layout verification failed")
    return boot_image, ramdisk_gz


def build_patcher_ramdisk(
    v5: dict, payload: list[PayloadFile], manifest_bytes: bytes,
) -> tuple[bytes, bytes, bytes, int, int]:
    orig_cpio = ramdisk.gunzip_exact(v5["sections"]["ramdisk"])
    orig_entries, consumed = ramdisk.parse_cpio(orig_cpio)
    if not orig_entries:
        raise AssertionError("V5 ramdisk is empty")
    orig_by_rel: dict[str, dict] = {}
    for entry in orig_entries:
        rel = ramdisk.norm_cpio_path(entry["name"])
        if rel in orig_by_rel:
            raise AssertionError(f"duplicate V5 CPIO path {rel}")
        orig_by_rel[rel] = entry
    if "init.target.rc" not in orig_by_rel or "sbin" not in orig_by_rel:
        raise AssertionError("V5 ramdisk lacks expected init.target.rc/sbin")
    if not stat.S_ISDIR(orig_by_rel["sbin"]["mode"]):
        raise AssertionError("V5 sbin is not a directory")
    if not stat.S_ISREG(orig_by_rel["init.target.rc"]["mode"]):
        raise AssertionError("V5 init.target.rc is not a regular file")
    patched_init = patch_init_rc(orig_by_rel["init.target.rc"]["data"])

    prefix = "./" if orig_entries[0]["name"].startswith("./") else ""
    entries = [dict(entry) for entry in orig_entries]
    for entry in entries:
        if ramdisk.norm_cpio_path(entry["name"]) == "init.target.rc":
            entry["data"] = patched_init
            entry["size"] = len(patched_init)

    planned_files: list[tuple[str, bytes, int]] = [
        ("patch/manifest.txt", manifest_bytes, 0o644),
    ]
    planned_files.extend((f"patch/{item.rel}", item.data, item.mode) for item in payload)
    planned_files.extend([
        ("sbin/patch_camfix.sh", PATCH_CAMFIX_BYTES, 0o755),
        ("sbin/reboot_camfix.sh", REBOOT_CAMFIX_BYTES, 0o755),
    ])
    planned_names = [name for name, _, _ in planned_files]
    if len(planned_names) != len(set(planned_names)):
        raise AssertionError("duplicate planned CPIO file path")
    if set(planned_names) & set(orig_by_rel):
        raise AssertionError("planned CPIO file path collides with V5 ramdisk")

    parent_dirs: set[str] = set()
    for rel in planned_names:
        for parent in PurePosixPath(rel).parents:
            name = parent.as_posix()
            if name not in ("", "."):
                parent_dirs.add(name)
    next_ino = max(entry["ino"] for entry in entries) + 1
    added_dirs: list[str] = []
    for rel in sorted(parent_dirs, key=lambda value: (value.count("/"), value)):
        if rel in orig_by_rel:
            if not stat.S_ISDIR(orig_by_rel[rel]["mode"]):
                raise AssertionError(f"V5 CPIO parent is not a directory: {rel}")
            continue
        entries.append(ramdisk.new_cpio_entry(
            prefix + rel, b"", next_ino, stat.S_IFDIR | 0o755,
        ))
        next_ino += 1
        added_dirs.append(rel)
    for rel, data, mode in planned_files:
        entries.append(ramdisk.new_cpio_entry(
            prefix + rel, data, next_ino, stat.S_IFREG | mode,
        ))
        next_ino += 1

    cpio_bytes = ramdisk.pack_cpio(entries)
    built_entries, built_consumed = ramdisk.parse_cpio(cpio_bytes)
    if built_consumed != len(cpio_bytes):
        raise AssertionError("built CPIO has unexpected trailing bytes")
    expected_total = len(orig_entries) + len(added_dirs) + len(planned_files)
    if len(built_entries) != expected_total:
        raise AssertionError("built CPIO entry count mismatch")

    built_by_rel: dict[str, dict] = {}
    for entry in built_entries:
        rel = ramdisk.norm_cpio_path(entry["name"])
        if rel in built_by_rel:
            raise AssertionError(f"duplicate built CPIO path {rel}")
        built_by_rel[rel] = entry
    metadata_keys = (
        "ino", "mode", "uid", "gid", "nlink", "mtime", "devmajor",
        "devminor", "rdevmajor", "rdevminor", "check", "name",
    )
    for rel, orig in orig_by_rel.items():
        built = built_by_rel[rel]
        for key in metadata_keys:
            if built[key] != orig[key]:
                raise AssertionError(f"V5 metadata changed for {rel}: {key}")
        if rel == "init.target.rc":
            if built["data"] != patched_init or built["size"] != len(patched_init):
                raise AssertionError("init.target.rc payload mismatch")
        elif built["data"] != orig["data"] or built["size"] != orig["size"]:
            raise AssertionError(f"V5 content changed for {rel}")
    if set(built_by_rel) != set(orig_by_rel) | set(added_dirs) | set(planned_names):
        raise AssertionError("unexpected paths in patcher ramdisk")
    for rel in added_dirs:
        entry = built_by_rel[rel]
        if (
            entry["mode"] != stat.S_IFDIR | 0o755 or entry["uid"] != 0
            or entry["gid"] != 0 or entry["data"] != b"" or entry["size"] != 0
        ):
            raise AssertionError(f"bad added CPIO directory {rel}")
    for rel, wanted, mode in planned_files:
        entry = built_by_rel[rel]
        if (
            entry["mode"] != stat.S_IFREG | mode or entry["uid"] != 0
            or entry["gid"] != 0 or entry["data"] != wanted or entry["size"] != len(wanted)
        ):
            raise AssertionError(f"bad embedded ramdisk file {rel}")
    ramdisk_gz = gzip.compress(cpio_bytes, compresslevel=9, mtime=0)
    if len(ramdisk_gz) >= RAMDISK_LIMIT:
        raise AssertionError(
            f"compressed ramdisk {len(ramdisk_gz)} is not below 14 MiB ({RAMDISK_LIMIT})"
        )
    if ramdisk.gunzip_exact(ramdisk_gz) != cpio_bytes:
        raise AssertionError("gzip round-trip mismatch")
    return cpio_bytes, ramdisk_gz, patched_init, len(added_dirs), len(built_entries)


def build_patcher_boot(v6: dict, v5: dict, payload: list[PayloadFile], manifest_bytes: bytes):
    cpio_bytes, ramdisk_gz, patched_init, added_dirs, entry_count = build_patcher_ramdisk(
        v5, payload, manifest_bytes,
    )
    boot_patcher, digest = bootimg.pack_boot(
        v6["sections"]["kernel"], ramdisk_gz, v6["sections"]["dt"],
    )
    header = bootimg.parse_boot_image(boot_patcher)
    if (
        header["computed_end"] != len(boot_patcher) or not header["padding_zero"]
        or header["kernel_size"] != len(v6["sections"]["kernel"])
        or header["ramdisk_size"] != len(ramdisk_gz)
        or header["dt_size"] != len(v6["sections"]["dt"])
        or header["sections"]["kernel"] != v6["sections"]["kernel"]
        or header["sections"]["dt"] != v6["sections"]["dt"]
        or header["sections"]["ramdisk"] != ramdisk_gz
        or header["id"][:20] != digest or header["id"][20:] != b"\0" * 12
    ):
        raise AssertionError("boot_patcher.img layout check failed")
    return boot_patcher, {
        "compressed_ramdisk_bytes": len(ramdisk_gz),
        "compressed_ramdisk_sha256": sha256(ramdisk_gz),
        "cpio_bytes": len(cpio_bytes),
        "cpio_sha256": sha256(cpio_bytes),
        "cpio_entries": entry_count,
        "added_directories": added_dirs,
        "patched_init_sha256": sha256(patched_init),
    }


# ---- Fastboot launcher texts ----


def build_patch_camera_bat() -> bytes:
    lines = [
        "@echo off",
        "setlocal EnableExtensions",
        'cd /d "%~dp0"',
        'set "PATH=%~dp0platform-tools;%PATH%"',
        "",
        "echo Cancro Camera Fix - MIUI V5 KXDCNBH34.0 fastboot patch",
        "echo.",
        "",
        "echo [1/5] Checking fastboot device...",
        "fastboot getvar product",
        "if errorlevel 1 goto :fail",
        "",
        "echo [2/5] Booting temporary patcher...",
        "fastboot boot images\\boot_patcher.img",
        "if errorlevel 1 goto :fail",
        "echo Waiting 5 seconds for the on-device patch and bootloader reboot...",
        "ping -n 6 127.0.0.1 >nul",
        "",
        "echo [3/5] Flashing fixed boot image...",
        "fastboot flash boot images\\boot.img",
        "if errorlevel 1 goto :fail",
        "",
        "echo [4/5] Flashing boot1 backup...",
        "fastboot flash boot1 images\\boot.img",
        "if errorlevel 1 goto :fail",
        "",
        "echo [5/5] Rebooting...",
        "fastboot reboot",
        "if errorlevel 1 goto :fail",
        "",
        "echo.",
        "echo Patch complete.",
        'if /i not "%~1"=="--no-pause" pause',
        "exit /b 0",
        "",
        ":fail",
        "echo.",
        "echo Patch failed. Keep the device connected and check the messages above.",
        'if /i not "%~1"=="--no-pause" pause',
        "exit /b 1",
    ]
    return ("\r\n".join(lines) + "\r\n").encode("ascii")


def build_patch_camera_sh() -> bytes:
    lines = [
        "#!/bin/sh",
        "set -u",
        'BASE=$(CDPATH= cd "$(dirname "$0")" && pwd) || exit 1',
        'cd "$BASE" || exit 1',
        'PATH="$BASE/platform-tools:$PATH"',
        "export PATH",
        "",
        'echo "Cancro Camera Fix - MIUI V5 KXDCNBH34.0 fastboot patch"',
        "echo",
        "",
        'echo "[1/5] Checking fastboot device..."',
        "fastboot getvar product || exit 1",
        "",
        'echo "[2/5] Booting temporary patcher..."',
        "fastboot boot images/boot_patcher.img || exit 1",
        'echo "Waiting 5 seconds for the on-device patch and bootloader reboot..."',
        "sleep 5",
        "",
        'echo "[3/5] Flashing fixed boot image..."',
        "fastboot flash boot images/boot.img || exit 1",
        "",
        'echo "[4/5] Flashing boot1 backup..."',
        "fastboot flash boot1 images/boot.img || exit 1",
        "",
        'echo "[5/5] Rebooting..."',
        "fastboot reboot || exit 1",
        "",
        "echo",
        'echo "Patch complete."',
    ]
    return ("\n".join(lines) + "\n").encode("ascii")


def build_readme() -> bytes:
    lines = [
        "Cancro Camera Fix - MIUI V5 KXDCNBH34.0 Fastboot Patch",
        "=======================================================",
        "",
        "Patch-only package. For MIUI V5 KXDCNBH34.0 on cancro only.",
        "Back up important data and keep the battery charged. Do not disconnect",
        "the USB cable while flashing.",
        "",
        "Windows",
        "-------",
        "1. Extract the whole ZIP to a folder.",
        "2. Boot the phone into Fastboot mode and connect it by USB.",
        "3. Run patch_camera.bat. It pauses at the end; use",
        "   patch_camera.bat --no-pause for an unattended run.",
        "",
        "Linux/macOS (a host fastboot must be on PATH)",
        "--------------------------------------------",
        "Open a terminal in the extracted folder and run: sh patch_camera.sh",
        "",
        "The five steps are: check Fastboot, boot the temporary patcher, flash boot,",
        "flash boot1, and reboot. Step 2 waits five seconds for the on-device patch",
        "to finish and return the phone to Fastboot.",
    ]
    return ("\n".join(lines) + "\n").encode("ascii")


PATCH_CAMERA_BAT_BYTES = build_patch_camera_bat()
PATCH_CAMERA_SH_BYTES = build_patch_camera_sh()
README_BYTES = build_readme()


def verify_launcher_texts() -> None:
    if b"\r\n" not in PATCH_CAMERA_BAT_BYTES:
        raise AssertionError("batch launcher is not CRLF")
    stripped_bat = PATCH_CAMERA_BAT_BYTES.replace(b"\r\n", b"")
    if b"\n" in stripped_bat or b"\r" in stripped_bat:
        raise AssertionError("batch launcher has a bare CR or LF")
    if b"timeout" in PATCH_CAMERA_BAT_BYTES.lower():
        raise AssertionError("batch launcher must not contain timeout")
    for step in range(1, 6):
        if f"[{step}/5]".encode("ascii") not in PATCH_CAMERA_BAT_BYTES:
            raise AssertionError(f"batch launcher lacks step [{step}/5]")
    for required in (
        b"fastboot boot images\\boot_patcher.img",
        b"ping -n 6 127.0.0.1 >nul",
        b"fastboot flash boot images\\boot.img",
        b"fastboot flash boot1 images\\boot.img",
        b"fastboot reboot", b"--no-pause",
    ):
        if required not in PATCH_CAMERA_BAT_BYTES:
            raise AssertionError(f"batch launcher missing {required!r}")
    bat_order = [
        PATCH_CAMERA_BAT_BYTES.index(token) for token in (
            b"fastboot boot images\\boot_patcher.img",
            b"ping -n 6 127.0.0.1 >nul",
            b"fastboot flash boot images\\boot.img",
            b"fastboot flash boot1 images\\boot.img",
            b"fastboot reboot",
        )
    ]
    if bat_order != sorted(bat_order) or len(set(bat_order)) != len(bat_order):
        raise AssertionError("batch launcher steps are out of order")

    if b"\r" in PATCH_CAMERA_SH_BYTES or not PATCH_CAMERA_SH_BYTES.startswith(b"#!/bin/sh\n"):
        raise AssertionError("shell launcher is not LF-only /bin/sh")
    for step in range(1, 6):
        if f"[{step}/5]".encode("ascii") not in PATCH_CAMERA_SH_BYTES:
            raise AssertionError(f"shell launcher lacks step [{step}/5]")
    for required in (
        b"fastboot boot images/boot_patcher.img", b"sleep 5\n",
        b"fastboot flash boot images/boot.img", b"fastboot flash boot1 images/boot.img",
        b"fastboot reboot",
    ):
        if required not in PATCH_CAMERA_SH_BYTES:
            raise AssertionError(f"shell launcher missing {required!r}")
    sh_order = [
        PATCH_CAMERA_SH_BYTES.index(token) for token in (
            b"fastboot boot images/boot_patcher.img", b"sleep 5\n",
            b"fastboot flash boot images/boot.img", b"fastboot flash boot1 images/boot.img",
            b"fastboot reboot",
        )
    ]
    if sh_order != sorted(sh_order) or len(set(sh_order)) != len(sh_order):
        raise AssertionError("shell launcher steps are out of order")
    if b"\r" in README_BYTES:
        raise AssertionError("README contains CR")


# ---- KitKat Edify recovery package ----


def build_updater_script(payload: list[PayloadFile]) -> bytes:
    lines = [
        'assert(getprop("ro.product.device") == "cancro" || getprop("ro.build.product") == "cancro" || abort("This package is for \\"cancro\\" devices; this is a \\"" + getprop("ro.product.device") + "\\"."););',
        'ifelse(is_mounted("/system"), unmount("/system"));',
        'mount("ext4", "EMMC", "/dev/block/platform/msm_sdcc.1/by-name/system", "/system") || abort("Failed to mount /system");',
        'file_getprop("/system/build.prop", "ro.build.version.incremental") == "KXDCNBH34.0" || abort("This package requires MIUI V5 KXDCNBH34.0");',
        'package_extract_dir("system", "/system") || abort("Failed to extract the system payload");',
    ]
    for item in payload:
        lines.append(
            f'set_metadata("{item.rel}", "uid", {item.uid}, "gid", {item.gid}, '
            f'"mode", 0{item.mode:o}, "selinux", "u:object_r:system_file:s0");'
        )
    lines.extend([
        'package_extract_file("boot.img", "/dev/block/platform/msm_sdcc.1/by-name/boot") || abort("Failed to write boot");',
        'run_program("/sbin/sh", "-c", "if [ -e /dev/block/platform/msm_sdcc.1/by-name/boot1 ]; then dd if=/dev/block/platform/msm_sdcc.1/by-name/boot of=/dev/block/platform/msm_sdcc.1/by-name/boot1 bs=2048 count=5775; fi");',
        'unmount("/system");',
    ])
    return ("\n".join(lines) + "\n").encode("ascii")


def verify_updater_script(script: bytes, payload: list[PayloadFile]) -> None:
    if b"\r" in script or b"\x00" in script or not script.endswith(b"\n"):
        raise AssertionError("updater-script line endings are not LF-only")
    text = script.decode("ascii")
    metadata_lines = [line for line in text.splitlines() if line.startswith("set_metadata(")]
    if len(metadata_lines) != EXPECTED_PAYLOAD_COUNT:
        raise AssertionError("updater-script set_metadata line count mismatch")
    for item, line in zip(payload, metadata_lines):
        expected = (
            f'set_metadata("{item.rel}", "uid", {item.uid}, "gid", {item.gid}, '
            f'"mode", 0{item.mode:o}, "selinux", "u:object_r:system_file:s0");'
        )
        if line != expected:
            raise AssertionError(f"set_metadata mismatch for {item.rel}")
    if text.count("set_metadata(") != EXPECTED_PAYLOAD_COUNT:
        raise AssertionError("set_metadata token count mismatch")
    required_order = [
        '"cancro"', 'ifelse(is_mounted("/system"), unmount("/system"));',
        'mount("ext4", "EMMC", "/dev/block/platform/msm_sdcc.1/by-name/system", "/system")',
        'file_getprop("/system/build.prop", "ro.build.version.incremental") == "KXDCNBH34.0"',
        'package_extract_dir("system", "/system")',
        'package_extract_file("boot.img", "/dev/block/platform/msm_sdcc.1/by-name/boot")',
        'run_program("/sbin/sh", "-c", "if [ -e /dev/block/platform/msm_sdcc.1/by-name/boot1 ]; then dd if=/dev/block/platform/msm_sdcc.1/by-name/boot of=/dev/block/platform/msm_sdcc.1/by-name/boot1 bs=2048 count=5775; fi");',
        'unmount("/system");',
    ]
    positions = [text.index(token) for token in required_order]
    if positions != sorted(positions) or len(set(positions)) != len(positions):
        raise AssertionError("updater-script operations are out of order")


# ---- Deterministic ZIP construction and validation ----


def build_zip_bytes(items: list[ZipItem], label: str) -> bytes:
    names = [item.name for item in items]
    if len(names) != len(set(names)):
        raise AssertionError(f"{label}: duplicate ZIP names")
    for name in names:
        safe_relative_path(name)
        if name.endswith("/"):
            raise AssertionError(f"{label}: directory entries are not expected: {name}")
    buffer = io.BytesIO()
    with zipfile.ZipFile(
        buffer, "w", compression=zipfile.ZIP_DEFLATED,
        allowZip64=True, compresslevel=9,
    ) as archive:
        archive.comment = b""
        for item in items:
            info = zipfile.ZipInfo(item.name, date_time=ZIP_TIMESTAMP)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            info.create_version = 20
            info.extract_version = 20
            info.external_attr = ((stat.S_IFREG | item.mode) & 0xFFFF) << 16
            info.comment = b""
            info.extra = b""
            archive.writestr(
                info, item.data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9,
            )
    return buffer.getvalue()


def verify_zip_bytes(package: bytes, items: list[ZipItem], label: str) -> dict:
    with zipfile.ZipFile(io.BytesIO(package), "r") as archive:
        if archive.testzip() is not None:
            raise AssertionError(f"{label}: ZIP CRC verification failed")
        if archive.comment != b"":
            raise AssertionError(f"{label}: ZIP comment is not empty")
        names = archive.namelist()
        if len(names) != len(set(names)):
            raise AssertionError(f"{label}: duplicate ZIP names")
        if names != [item.name for item in items]:
            raise AssertionError(f"{label}: ZIP entry list mismatch")
        for item in items:
            info = archive.getinfo(item.name)
            if info.date_time != ZIP_TIMESTAMP:
                raise AssertionError(f"{label}: bad timestamp for {item.name}")
            if info.comment != b"" or info.extra != b"":
                raise AssertionError(f"{label}: nonempty comment/extra for {item.name}")
            mode = (info.external_attr >> 16) & 0xFFFF
            if mode != stat.S_IFREG | item.mode:
                raise AssertionError(f"{label}: mode mismatch for {item.name}")
            if archive.read(info) != item.data:
                raise AssertionError(f"{label}: data mismatch for {item.name}")
    return {"entries": len(items), "bytes": len(package), "sha256": sha256(package)}


def verify_patcher_ramdisk_from_zip(
    fastboot_package: bytes, v5: dict, v6: dict,
    payload: list[PayloadFile], manifest_bytes: bytes,
    expected_cpio_entries: int,
) -> tuple[int, str, str]:
    with zipfile.ZipFile(io.BytesIO(fastboot_package), "r") as archive:
        boot = archive.read("images/boot_patcher.img")
    header = bootimg.parse_boot_image(boot)
    if header["computed_end"] != len(boot) or not header["padding_zero"]:
        raise AssertionError("boot_patcher.img has unexpected trailing bytes")
    if header["page_size"] != bootimg.PAGE:
        raise AssertionError("boot_patcher.img page size mismatch")
    if header["sections"]["kernel"] != v6["sections"]["kernel"]:
        raise AssertionError("boot_patcher.img kernel is not V6")
    if header["sections"]["dt"] != v6["sections"]["dt"]:
        raise AssertionError("boot_patcher.img QCDT is not V6")
    ramdisk_gz = header["sections"]["ramdisk"]
    if len(ramdisk_gz) >= RAMDISK_LIMIT:
        raise AssertionError("boot_patcher.img compressed ramdisk is not below 14 MiB")
    cpio = ramdisk.gunzip_exact(ramdisk_gz)
    built_entries, consumed = ramdisk.parse_cpio(cpio)
    if consumed != len(cpio):
        raise AssertionError("boot_patcher.img CPIO has trailing bytes")
    if len(built_entries) != expected_cpio_entries:
        raise AssertionError("boot_patcher.img CPIO entry count mismatch")
    by_rel = {ramdisk.norm_cpio_path(entry["name"]): entry for entry in built_entries}
    if len(by_rel) != len(built_entries):
        raise AssertionError("boot_patcher.img CPIO has duplicate paths")
    if by_rel[f"patch/{CAMERA_REL}"]["data"] != next(
        entry.data for entry in payload if entry.rel == CAMERA_REL
    ):
        raise AssertionError("boot_patcher.img does not contain the patched camera HAL")
    if sha256(by_rel[f"patch/{CAMERA_REL}"]["data"]) != CAMERA_SHA256:
        raise AssertionError("boot_patcher.img camera HAL hash mismatch")
    if by_rel["patch/manifest.txt"]["data"] != manifest_bytes:
        raise AssertionError("boot_patcher.img manifest mismatch")
    for item in payload:
        if item.rel != CAMERA_REL and by_rel[f"patch/{item.rel}"]["data"] != item.data:
            raise AssertionError(f"boot_patcher.img non-camera payload mismatch: {item.rel}")
    if by_rel["sbin/patch_camfix.sh"]["data"] != PATCH_CAMFIX_BYTES:
        raise AssertionError("boot_patcher.img patch_camfix.sh mismatch")
    if by_rel["sbin/reboot_camfix.sh"]["data"] != REBOOT_CAMFIX_BYTES:
        raise AssertionError("boot_patcher.img reboot_camfix.sh mismatch")
    for rel, mode in (("sbin/patch_camfix.sh", 0o755), ("sbin/reboot_camfix.sh", 0o755)):
        if (
            by_rel[rel]["mode"] != stat.S_IFREG | mode
            or by_rel[rel]["uid"] != 0 or by_rel[rel]["gid"] != 0
        ):
            raise AssertionError(f"boot_patcher.img bad metadata for {rel}")
    init = by_rel["init.target.rc"]["data"]
    for required in (BU63163_LINE, SECCHECK_NEW, POSTFS_NEW, MDPCOMP_NEW, CAMFIX_SERVICE):
        if init.count(required) != 1:
            raise AssertionError(f"boot_patcher.img init.target.rc missing {required!r}")
    if b"\r" in init:
        raise AssertionError("boot_patcher.img init.target.rc contains CR")
    return len(ramdisk_gz), sha256(ramdisk_gz), sha256(boot)


# ---- CLI and build orchestration ----


def load_platform_tools(tools_dir: Path | None) -> list[tuple[str, bytes, int]]:
    if tools_dir is None:
        return []
    if not tools_dir.is_dir():
        raise AssertionError(f"platform-tools directory not found: {tools_dir}")
    result = []
    for name, mode in (
        ("platform-tools/fastboot.exe", 0o755),
        ("platform-tools/AdbWinApi.dll", 0o644),
        ("platform-tools/AdbWinUsbApi.dll", 0o644),
        ("platform-tools/NOTICE.txt", 0o644),
    ):
        data = (tools_dir / PurePosixPath(name).name).read_bytes()
        if not data:
            raise AssertionError(f"empty platform-tool file: {name}")
        result.append((name, data, mode))
    return result


def build(v5_dir: Path, v6_dir: Path, out_dir: Path, tools_dir: Path | None) -> dict:
    v5_dir = v5_dir.resolve()
    v6_dir = v6_dir.resolve()
    out_dir = out_dir.resolve()
    if not v5_dir.is_dir() or not v6_dir.is_dir():
        raise AssertionError("--v5-dir and --v6-dir must be existing directories")
    if not (v5_dir / "boot.img").is_file() or not (v6_dir / "boot.img").is_file():
        raise AssertionError("both source directories must contain boot.img")

    v5, v6 = load_source_boots(v5_dir, v6_dir)
    source_camera, camera_bytes, patch_bytes, file_off, decoded_list = build_patched_camera(v6_dir)
    if len(PATCH_SPEC) != 29 or len(decoded_list) != 29:
        raise AssertionError("expected exactly 29 decoded patch instructions")
    decoded = {insn.addr: insn for insn in decoded_list}
    emu_results = run_emulator_tests(decoded)
    if len(emu_results) != 5:
        raise AssertionError("expected exactly five emulator cases")

    payload, manifest_bytes = load_payload(v6_dir, camera_bytes)
    verify_ramdisk_scripts()
    verify_launcher_texts()

    permanent_boot, permanent_ramdisk_gz = build_permanent_boot(v5, v6)
    boot_patcher, patcher_info = build_patcher_boot(v6, v5, payload, manifest_bytes)
    updater_script = build_updater_script(payload)
    verify_updater_script(updater_script, payload)
    update_binary_path = v5_dir / "META-INF" / "com" / "google" / "android" / "update-binary"
    update_binary = update_binary_path.read_bytes()
    if not update_binary:
        raise AssertionError("empty V5 update-binary")

    tools = load_platform_tools(tools_dir.resolve() if tools_dir is not None else None)
    fastboot_items = [
        ZipItem("images/boot_patcher.img", boot_patcher, 0o644),
        ZipItem("images/boot.img", permanent_boot, 0o644),
    ]
    fastboot_items.extend(ZipItem(name, data, mode) for name, data, mode in tools)
    fastboot_items.extend([
        ZipItem("patch_camera.bat", PATCH_CAMERA_BAT_BYTES, 0o644),
        ZipItem("patch_camera.sh", PATCH_CAMERA_SH_BYTES, 0o755),
        ZipItem("README.txt", README_BYTES, 0o644),
    ])
    recovery_items = [
        ZipItem("META-INF/com/google/android/update-binary", update_binary, 0o755),
        ZipItem("META-INF/com/google/android/updater-script", updater_script, 0o644),
        ZipItem("boot.img", permanent_boot, 0o644),
    ]
    recovery_items.extend(ZipItem(item.rel, item.data, item.mode) for item in payload)

    fastboot_package = build_zip_bytes(fastboot_items, "Fastboot ZIP")
    recovery_package = build_zip_bytes(recovery_items, "Recovery ZIP")
    fast_info = verify_zip_bytes(fastboot_package, fastboot_items, "Fastboot ZIP")
    recovery_info = verify_zip_bytes(recovery_package, recovery_items, "Recovery ZIP")

    with zipfile.ZipFile(io.BytesIO(fastboot_package), "r") as archive:
        if archive.read("images/boot.img") != permanent_boot:
            raise AssertionError("Fastboot ZIP permanent boot.img mismatch")
        if archive.read("images/boot_patcher.img") != boot_patcher:
            raise AssertionError("Fastboot ZIP boot_patcher.img mismatch")
        if archive.read("patch_camera.bat") != PATCH_CAMERA_BAT_BYTES:
            raise AssertionError("Fastboot ZIP batch launcher mismatch")
        if archive.read("patch_camera.sh") != PATCH_CAMERA_SH_BYTES:
            raise AssertionError("Fastboot ZIP shell launcher mismatch")
        if archive.read("README.txt") != README_BYTES:
            raise AssertionError("Fastboot ZIP README mismatch")
    with zipfile.ZipFile(io.BytesIO(recovery_package), "r") as archive:
        if archive.read("boot.img") != permanent_boot:
            raise AssertionError("Recovery ZIP permanent boot.img mismatch")
        if archive.read("META-INF/com/google/android/update-binary") != update_binary:
            raise AssertionError("Recovery ZIP update-binary is not the exact V5 copy")
        if archive.read("META-INF/com/google/android/updater-script") != updater_script:
            raise AssertionError("Recovery ZIP updater-script mismatch")
        camera_in_zip = archive.read(CAMERA_REL)
        if camera_in_zip != camera_bytes or sha256(camera_in_zip) != CAMERA_SHA256:
            raise AssertionError("Recovery ZIP camera HAL hash mismatch")
        other_count = 0
        for item in payload:
            if item.rel == CAMERA_REL:
                continue
            if archive.read(item.rel) != item.data:
                raise AssertionError(f"Recovery ZIP V6 payload mismatch: {item.rel}")
            other_count += 1
        if other_count != EXPECTED_OTHER_COUNT or len(archive.namelist()) != EXPECTED_PAYLOAD_COUNT + 3:
            raise AssertionError("Recovery ZIP payload count mismatch")

    compressed_ramdisk_size, compressed_ramdisk_sha256, patcher_sha256 = verify_patcher_ramdisk_from_zip(
        fastboot_package, v5, v6, payload, manifest_bytes, patcher_info["cpio_entries"],
    )
    if patcher_sha256 != sha256(boot_patcher):
        raise AssertionError("boot_patcher.img hash changed inside Fastboot ZIP")

    out_dir.mkdir(parents=True, exist_ok=True)
    artifacts = {
        "boot.img": permanent_boot,
        "boot_patcher.img": boot_patcher,
        FASTBOOT_ZIP_NAME: fastboot_package,
        RECOVERY_ZIP_NAME: recovery_package,
    }
    for name, data in artifacts.items():
        destination = out_dir / name
        destination.write_bytes(data)
        if destination.read_bytes() != data:
            raise AssertionError(f"{name}: disk read-back mismatch")

    summary = {
        "status": "PASS",
        "artifacts": {
            name: {"bytes": len(data), "sha256": sha256(data)}
            for name, data in artifacts.items()
        },
        "camera_msm8974_so": {
            "bytes": len(camera_bytes), "sha256": sha256(camera_bytes),
            "source_sha256": sha256(source_camera),
            "patch_region": f"{PATCH_VA:#x}..{PATCH_END - 1:#x}",
            "patch_bytes": len(patch_bytes),
            "original_region_sha256": EXPECTED_ORIGINAL_SHA256,
            "patched_region_sha256": sha256(patch_bytes),
            "decoded_instructions": len(decoded_list),
            "emulator_cases": [{"case": label, "output": list(got), "steps": steps}
                               for label, got, steps in emu_results],
        },
        "permanent_boot_img": {
            "bytes": len(permanent_boot), "pages": len(permanent_boot) // bootimg.PAGE,
            "sha256": sha256(permanent_boot),
            "compressed_ramdisk_bytes": len(permanent_ramdisk_gz),
            "compressed_ramdisk_sha256": sha256(permanent_ramdisk_gz),
        },
        "boot_patcher_img": {
            "bytes": len(boot_patcher), "sha256": sha256(boot_patcher),
            "compressed_ramdisk_bytes": compressed_ramdisk_size,
            "compressed_ramdisk_sha256": compressed_ramdisk_sha256,
            **patcher_info,
        },
        "fastboot_zip": {
            **fast_info, "name": FASTBOOT_ZIP_NAME,
            "platform_tools_bundled": bool(tools),
        },
        "recovery_zip": {**recovery_info, "name": RECOVERY_ZIP_NAME},
        "payload_files": len(payload),
        "v6_matching_non_camera_files": EXPECTED_OTHER_COUNT,
        "payload_manifest_sha256": sha256(manifest_bytes),
        "zip_timestamp": list(ZIP_TIMESTAMP),
        "zip_comments": "empty",
    }
    print(json.dumps(summary, indent=2))
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--v5-dir", required=True, type=Path,
                        help="MIUI V5 KXDCNBH34.0 source directory")
    parser.add_argument("--v6-dir", required=True, type=Path,
                        help="MIUI V6 source directory containing the camera payload")
    parser.add_argument("--out-dir", required=True, type=Path,
                        help="directory for boot images and deterministic ZIPs")
    parser.add_argument("--platform-tools-dir", type=Path, default=None,
                        help="optional directory with fastboot.exe, its two DLLs, and NOTICE.txt")
    args = parser.parse_args(argv)
    build(args.v5_dir, args.v6_dir, args.out_dir, args.platform_tools_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
