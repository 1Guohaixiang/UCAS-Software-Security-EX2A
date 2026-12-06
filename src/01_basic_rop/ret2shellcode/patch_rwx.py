#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
patch_rwx.py —— 还原“老式 ld”给数据段加执行权限的行为。

背景：
    ret2shellcode 这道题 2009 年前后编译，作者预期 buf2（.bss）可执行。
    当时的链接器常把包含 .bss 的 PT_LOAD 段标成 RWE；而现代 ld 只给 RW，
    现代内核也严格按 p_flags 设置页权限，于是跳到 buf2 会触发 NX。
    本脚本只修改 ELF 程序头中 RW 数据段的 p_flags（+PF_X），不改任何代码，
    输出到 ret2shellcode_rwx，原始二进制保持不变。

用法：
    python3 patch_rwx.py
"""
from pathlib import Path
import shutil
import struct
import sys

HERE = Path(__file__).resolve().parent
SRC = HERE / "ret2shellcode"
DST = HERE / "ret2shellcode_rwx"

PT_LOAD = 1
PF_X, PF_W, PF_R = 1, 2, 4


def main():
    data = bytearray(SRC.read_bytes())
    assert data[:4] == b"\x7fELF" and data[4] == 1, "需要 32 位 ELF"

    e_phoff = struct.unpack_from("<I", data, 0x1C)[0]
    e_phentsize = struct.unpack_from("<H", data, 0x2A)[0]
    e_phnum = struct.unpack_from("<H", data, 0x2C)[0]

    patched = 0
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags = struct.unpack_from(
            "<IIIIIII", data, off
        )
        if p_type == PT_LOAD and p_flags == (PF_R | PF_W):
            print(f"[*] PT_LOAD#{i}: vaddr={p_vaddr:#x} flags=RW -> RWE")
            struct.pack_into("<I", data, off + 24, p_flags | PF_X)
            patched += 1

    if not patched:
        print("[!] 没有找到 RW 的 PT_LOAD 段，可能已经打过补丁")
    DST.write_bytes(data)
    DST.chmod(0o755)
    print(f"[+] 已生成 {DST.name}")


if __name__ == "__main__":
    main()
