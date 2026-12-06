#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""拼接报告 HTML 并生成 PDF。用法：python3 build_report.py <git_url>"""
import subprocess
import sys
from pathlib import Path

from weasyprint import HTML

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
DEFAULT_URL = "https://github.com/1Guohaixiang/UCAS-Software-Security-EX2A"

def git(*args):
    try:
        return subprocess.check_output(["git", "-C", str(REPO), *args], text=True, stderr=subprocess.DEVNULL)
    except Exception as e:
        return f"(git 输出不可用: {e})"

def main():
    url = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_URL
    parts = [HERE / f"part{i}_{name}.html" for i, name in
             [(0, "head"), (0, "toc"), (1, "ch1"), (2, "ch2"), (3, "ch3"), (4, "ch45")]]
    html = "".join(p.read_text(encoding="utf-8") for p in parts)

    log = git("log", "--oneline", "-13")
    log_stat = git("log", "--stat", "-3", "--format=--- %h %s")
    log_text = log.rstrip() + "\n\n" + log_stat.rstrip()

    html = html.replace("__GIT_URL__", url).replace("__GIT_LOG__", log_text)
    (HERE / "report.html").write_text(html, encoding="utf-8")

    out = HERE / "郭海翔_202628015059009_ex2A_report.pdf"
    HTML(string=html, base_url=str(HERE)).write_pdf(str(out))
    print("PDF:", out, out.stat().st_size, "bytes")

    try:
        from pypdf import PdfReader
        r = PdfReader(str(out))
        print("pages:", len(r.pages))
    except Exception as e:
        print("pypdf:", e)

if __name__ == "__main__":
    main()
