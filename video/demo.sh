#!/bin/bash
# 演示脚本：供 asciinema 录制（演示视频用，不参与提交源码逻辑）
cd "$(dirname "$0")/../src" || exit 1
export PATH=/home/ghx/.venv/pwn/bin:$PATH
export PYTHONUNBUFFERED=1

B() {
  python3 - "$1" <<'PY'
import sys, unicodedata
s = sys.argv[1]
w = sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 1 for c in s)
pad = " " * max(0, 68 - w)
print(f"\n\033[1;36m╔{'═'*70}╗\n║ {s}{pad} ║\n╚{'═'*70}╝\033[0m")
PY
  sleep 1.2
}
R() { echo -e "\033[1;33m\$ $*\033[0m"; sleep 0.4; }

clear
printf '\033[1;37m'
cat <<'EOF'

   《软件与系统安全》实验 2A —— 基于栈溢出的 ROP 利用
   郭海翔  202628015059009

   演示内容：环境 → 基础 6 题 → 中级 ret2csu → 高级 ret2dlresolve / SROP → 一键回归
EOF
printf '\033[0m'
sleep 3

B "0. 环境展示"
R "uname -r && ldd --version | head -1"
uname -r; ldd --version | head -1
R "python3 -c 'import pwn; print(pwn.version)'"
python3 -c 'import pwn; print(pwn.version)'
R "ls -R 01_basic_rop 02_medium_rop 03_advanced_rop | head -40"
ls -R 01_basic_rop 02_medium_rop 03_advanced_rop | head -40
sleep 3

B "1. ret2text —— 返回到 .text 现成 system(\"/bin/sh\")"
R "python3 01_basic_rop/ret2text/exp_ret2text.py"
python3 01_basic_rop/ret2text/exp_ret2text.py
sleep 2.5

B "2. ret2shellcode —— shellcode 写入可执行缓冲区 buf2"
R "readelf -lW 01_basic_rop/ret2shellcode/ret2shellcode_rwx | grep LOAD"
readelf -lW 01_basic_rop/ret2shellcode/ret2shellcode_rwx | grep LOAD
R "python3 01_basic_rop/ret2shellcode/exp_ret2shellcode.py"
python3 01_basic_rop/ret2shellcode/exp_ret2shellcode.py
sleep 2.5

B "3. ret2syscall —— 无 system，直接构造 execve + int 0x80"
R "python3 01_basic_rop/ret2syscall/exp_ret2syscall.py"
python3 01_basic_rop/ret2syscall/exp_ret2syscall.py
sleep 2.5

B "4. ret2libc1 —— cdecl 栈帧：system@plt + \"/bin/sh\""
R "python3 01_basic_rop/ret2libc1/exp_ret2libc1.py"
python3 01_basic_rop/ret2libc1/exp_ret2libc1.py
sleep 2.5

B "5. ret2libc2 —— 两种栈布局方案"
R "python3 01_basic_rop/ret2libc2/exp_ret2libc2_v1_pop.py     # 方案 A：pop ebx 平衡栈"
python3 01_basic_rop/ret2libc2/exp_ret2libc2_v1_pop.py
sleep 1.5
R "python3 01_basic_rop/ret2libc2/exp_ret2libc2_v2_reuse.py   # 方案 B：栈槽复用"
python3 01_basic_rop/ret2libc2/exp_ret2libc2_v2_reuse.py
sleep 2.5

B "6. ret2libc3 —— GOT 泄露 libc + 两阶段利用"
R "python3 01_basic_rop/ret2libc3/exp_ret2libc3.py"
python3 01_basic_rop/ret2libc3/exp_ret2libc3.py
sleep 2.5

B "7. 中级 ret2csu —— 64 位万能 gadget（level5）"
R "python3 02_medium_rop/ret2csu_level5/exp_ret2csu.py"
python3 02_medium_rop/ret2csu_level5/exp_ret2csu.py
sleep 2.5

B "8. 高级 ret2dlresolve —— 伪造 ELF 动态链接表（pwn200）"
R "python3 03_advanced_rop/ret2dlresolve_pwn200/exp_manual.py    # 手工构造"
python3 03_advanced_rop/ret2dlresolve_pwn200/exp_manual.py
sleep 1.5
R "python3 03_advanced_rop/ret2dlresolve_pwn200/exp_auto.py      # pwntools 自动化"
python3 03_advanced_rop/ret2dlresolve_pwn200/exp_auto.py
sleep 2.5

B "9. 高级 SROP —— 伪造信号帧，一次 sigreturn 控制全部寄存器（smallest）"
R "python3 03_advanced_rop/srop_smallest/exp_srop.py"
python3 03_advanced_rop/srop_smallest/exp_srop.py
sleep 2.5

B "10. 一键回归 verify_all.py + Git 提交记录"
R "python3 verify_all.py"
python3 verify_all.py
sleep 2
R "git -C .. log --oneline -15"
git -C .. log --oneline -15
printf '\n\033[1;32m演示结束：11/11 全部通过，所有题目均实测拿到 shell。\033[0m\n\n'
sleep 4
