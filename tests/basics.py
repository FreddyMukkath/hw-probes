#!/usr/bin/env python3
"""Basic checks on every file in this repo (Python standard library, git and bash only):
links between the Markdown files work, shell and Python scripts have no syntax errors,
SVG files are valid XML, and no compiled programs were committed. Run: python3 tests/basics.py"""
import os, re, subprocess, sys
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
files = subprocess.run(["git", "ls-files", "-z"], capture_output=True, text=True, check=True).stdout.split("\0")
files = [f for f in files if f and os.path.isfile(f)]
problems, counts = [], {}


def count(kind):
    counts[kind] = counts.get(kind, 0) + 1


def slug(heading):
    """The anchor GitHub makes from a heading."""
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading).strip().lower()
    return re.sub(r"[^\w\- ]", "", text).replace(" ", "-")


def prose(path):
    """Markdown without code, where brackets aren't links and # isn't a heading."""
    return re.sub(r"^```.*?^```", "", open(path, encoding="utf-8").read(), flags=re.M | re.S)


for f in files:
    head = open(f, "rb").read(4)
    if head == b"\x7fELF" or head[:2] == b"MZ" or head in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        problems.append(f"{f}: compiled program")
    if f.endswith(".md"):
        text = re.sub(r"`[^`\n]*`", "", prose(f))
        for url in re.findall(r"\]\(([^)\s]+)\)", text) + re.findall(r'src="([^"]+)"', text):
            if re.match(r"[a-z]+:", url):
                continue                                    # other sites aren't checked
            count("links")
            path, _, anchor = url.partition("#")
            target = os.path.normpath(os.path.join(os.path.dirname(f), path)) if path else f
            if not os.path.exists(target):
                problems.append(f"{f}: broken link {url}")
            elif anchor and target.endswith(".md"):
                if anchor not in {slug(h) for h in re.findall(r"^#+ +(.+?)\s*$", prose(target), re.M)}:
                    problems.append(f"{f}: no heading for {url}")
    elif f.endswith(".py"):
        count("Python files")
        try:
            compile(open(f, encoding="utf-8").read(), f, "exec")
        except SyntaxError as e:
            problems.append(f"{f}: {e}")
    elif f.endswith(".svg"):
        count("SVG files")
        try:
            ET.parse(f)
        except ET.ParseError as e:
            problems.append(f"{f}: {e}")
    elif f.endswith(".sh") or re.match(rb"#!.*\b(ba)?sh\b", open(f, "rb").readline()):
        count("shell scripts")
        r = subprocess.run(["bash", "-n", f], capture_output=True, text=True)
        if r.returncode:
            problems.append(r.stderr.strip())

print(f"checked {len(files)} files: " + ", ".join(f"{n} {k}" for k, n in sorted(counts.items())))
print("\n".join(problems) or "basics: ok")
sys.exit(bool(problems))
