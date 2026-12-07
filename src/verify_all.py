#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
verify_all.py —— 一键回归验证：依次运行所有 exploit，检查是否真的拿到 shell。

判定标准：每个脚本在非交互模式下会执行 `id; whoami; pwd; echo __PWNED__; exit`，
输出中必须同时出现 `uid=` 与 `__PWNED__`。

用法：
    python3 verify_all.py          # 全部跑一遍
    python3 verify_all.py -k basic # 只跑基础题（按关键字过滤）

依赖：python3 + pwntools + 32 位运行库（与各 exp 脚本相同）。
"""
from pathlib import Path
import os
import subprocess
import sys
import time
import unicodedata

HERE = Path(__file__).resolve().parent

CASES = [
    ("basic", "ret2text",                    "01_basic_rop/ret2text/exp_ret2text.py"),
    ("basic", "ret2shellcode",               "01_basic_rop/ret2shellcode/exp_ret2shellcode.py"),
    ("basic", "ret2syscall",                 "01_basic_rop/ret2syscall/exp_ret2syscall.py"),
    ("basic", "ret2libc1",                   "01_basic_rop/ret2libc1/exp_ret2libc1.py"),
    ("basic", "ret2libc2 (pop ebx 平衡栈)",   "01_basic_rop/ret2libc2/exp_ret2libc2_v1_pop.py"),
    ("basic", "ret2libc2 (栈槽复用)",         "01_basic_rop/ret2libc2/exp_ret2libc2_v2_reuse.py"),
    ("basic", "ret2libc3 (GOT 泄露)",         "01_basic_rop/ret2libc3/exp_ret2libc3.py"),
    ("medium", "ret2csu (level5)",            "02_medium_rop/ret2csu_level5/exp_ret2csu.py"),
    ("advanced", "ret2dlresolve (手工)",       "03_advanced_rop/ret2dlresolve_pwn200/exp_manual.py"),
    ("advanced", "ret2dlresolve (pwntools)",   "03_advanced_rop/ret2dlresolve_pwn200/exp_auto.py"),
    ("advanced", "SROP (smallest)",            "03_advanced_rop/srop_smallest/exp_srop.py"),
]


def disp_width(s: str) -> int:
    return sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in s)


def pad_right(s: str, width: int) -> str:
    return s + " " * max(0, width - disp_width(s))


def run_case(script: Path):
    t0 = time.time()
    try:
        p = subprocess.run(
            [sys.executable, str(script)],
            cwd=str(script.parent),
            capture_output=True,
            timeout=90,
            text=True,
            errors="replace",
            env={**os.environ, "LOG": "error"},
        )
    except subprocess.TimeoutExpired:
        return False, time.time() - t0, "TIMEOUT"
    out = p.stdout + p.stderr
    ok = "__PWNED__" in out and "uid=" in out and p.returncode == 0
    detail = "OK" if ok else f"rc={p.returncode}"
    return ok, time.time() - t0, detail


def main():
    keyword = None
    if "-k" in sys.argv:
        keyword = sys.argv[sys.argv.index("-k") + 1]

    results = []
    print("=" * 78)
    print(f"{pad_right('级别', 10)}{pad_right('题目', 34)}{pad_right('耗时', 8)}结果")
    print("=" * 78)
    for level, name, rel in CASES:
        if keyword and keyword not in level and keyword not in name:
            continue
        script = HERE / rel
        if not script.exists():
            print(f"{pad_right(level, 10)}{pad_right(name, 34)}{pad_right('-', 8)}MISSING {rel}")
            results.append((level, name, False, 0.0, "missing"))
            continue
        ok, cost, detail = run_case(script)
        results.append((level, name, ok, cost, detail))
        status = f"{'PASS' if ok else 'FAIL'} ({detail})"
        print(f"{pad_right(level, 10)}{pad_right(name, 34)}{cost:>5.1f}s  {status}")

    print("-" * 78)
    total = len(results)
    passed = sum(1 for r in results if r[2])
    print(f"合计: {passed}/{total} 通过")
    if passed != total:
        print("\n失败用例：")
        for level, name, ok, cost, detail in results:
            if not ok:
                print(f"  - [{level}] {name}: {detail}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
