# UCAS《软件与系统安全》实验 2A —— 基于栈溢出的 ROP 利用

本仓库是实验 2A 的完整源码、复现脚本与报告素材，所有 Exp 均在 Ubuntu 24.04（glibc 2.39）实机验证。

## 目录

```
src/
├── 01_basic_rop/            基础 6 题（ret2text / ret2shellcode / ret2syscall / ret2libc1~3）
├── 02_medium_rop/           中级 ret2csu（HITCON level5）
├── 03_advanced_rop/         高级 ret2dlresolve（XDCTF2015 pwn200）与 SROP（smallest）
└── verify_all.py            一键回归（11/11 通过）
report/                      实验报告源文件与取证输出
video/                       演示脚本与录制
```

## 快速开始

```bash
# 依赖：python3 + pwntools；32 位运行库（Ubuntu: sudo apt install libc6-i386）
python3 -m pip install pwntools ROPgadget

cd src
python3 verify_all.py          # 全部 11 个利用
python3 verify_all.py -k basic # 只跑基础题
```

## 说明

- 每个 `exp_*.py` 顶部注明运行前提、保护条件、利用思路与栈布局。
- 脚本使用 `Path(__file__).parent` 定位二进制，任意工作目录均可运行。
- `ret2shellcode` 原始二进制在现代内核上 `.bss` 为 RW，需先运行 `patch_rwx.py` 生成 RWE 版本（报告中已说明原因）。
- `ret2dlresolve` 针对 Ubuntu 24.04 / glibc 2.39 下 `_dl_fixup` 的 `versym` 越界检查做了适配，见报告第 3.6 节；`verify_all.py` 全量回归 11/11 通过。
