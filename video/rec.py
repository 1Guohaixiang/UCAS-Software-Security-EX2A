#!/usr/bin/env python3
"""用 pty 录制 demo.sh，输出 asciicast v2，供 agg 渲染成 GIF/MP4。"""
import fcntl, json, os, pty, select, struct, subprocess, sys, termios, time

COLS, ROWS = 118, 30
HERE = "/home/ghx/ex2A_repo/video"
OUT = os.path.join(HERE, "demo.cast")

master, slave = pty.openpty()
fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
env = dict(os.environ)
env.update({"TERM": "xterm-256color", "COLUMNS": str(COLS), "LINES": str(ROWS),
            "PATH": "/home/ghx/.venv/pwn/bin:" + env.get("PATH", "")})

t0 = time.time()
p = subprocess.Popen(["bash", "demo.sh"], cwd=HERE, env=env,
                     stdin=slave, stdout=slave, stderr=slave, close_fds=True)
os.close(slave)

events = []
buf = b""
while True:
    r, _, _ = select.select([master], [], [], 0.2)
    if r:
        try:
            data = os.read(master, 65536)
        except OSError:
            break
        if not data:
            break
        events.append([round(time.time() - t0, 3), "o", data.decode("utf-8", "replace")])
    elif p.poll() is not None:
        # 再尝试读一次，排空
        try:
            data = os.read(master, 65536)
            if data:
                events.append([round(time.time() - t0, 3), "o", data.decode("utf-8", "replace")])
                continue
        except OSError:
            pass
        break
os.close(master)

with open(OUT, "w", encoding="utf-8") as f:
    f.write(json.dumps({"version": 2, "width": COLS, "height": ROWS,
                        "timestamp": int(t0), "env": {"SHELL": "/bin/bash", "TERM": "xterm-256color"}}) + "\n")
    for e in events:
        f.write(json.dumps(e, ensure_ascii=False) + "\n")
print("events:", len(events), "duration:", round(time.time() - t0, 1), "s")
