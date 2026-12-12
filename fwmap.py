#!/usr/bin/env python3
"""fwmap.py — map strings to the functions that use them in a raw ARM (A32) firmware
image, and disassemble functions by name or address. Read-only analysis.

Embedded firmware often logs its own function names ("fmt_x_parse()..."). This tool:
  1. loads the image at its base address,
  2. finds ASCII strings,
  3. finds ARM PC-relative loads (LDR Rd,[PC,#imm]) whose literal is a string address,
  4. walks back to the enclosing function prologue (STMFD/PUSH {..,lr}),
so you get {function address -> strings it references}, named by those strings.

Usage:
  fwmap.py IMAGE --base 0xc0100000 --grep isodemux          # functions using matching strings
  fwmap.py IMAGE --base 0xc0100000 --dis 0xc01234a0 [--len N]
  fwmap.py IMAGE --base 0xc0100000 --dis-name fmt_isodemux_parse_stsd_v
  fwmap.py IMAGE --base 0xc0100000 --callers 0xc01234a0     # BL call sites
"""
import argparse, bisect, re, struct, sys
import capstone

def load(path, base):
    d = open(path, "rb").read()
    return d, base

def strings(d, base, minlen=6):
    out = {}
    for m in re.finditer(rb"[\x20-\x7e\t\n\r]{%d,}" % minlen, d):
        out[base + m.start()] = m.group().decode("latin1")
    return out

def prologues(d, base):
    """Addresses of ARM STMFD sp!,{...,lr} (E92D4xxx) — function starts."""
    return [base + i for i in range(0, len(d) - 3, 4)
            if (struct.unpack_from("<I", d, i)[0] & 0xFFFF4000) == 0xE92D4000]

def literal_refs(d, base):
    """{literal VA: [instruction VAs]} for ARM LDR Rd,[PC,#+/-imm12]."""
    refs = {}
    for i in range(0, len(d) - 3, 4):
        w = struct.unpack_from("<I", d, i)[0]
        if (w & 0x0F7F0000) == 0x051F0000 and (w >> 28) != 0xF:
            imm = w & 0xFFF
            tgt = base + i + 8 + (imm if w & 0x00800000 else -imm)
            refs.setdefault(tgt, []).append(base + i)
    return refs

def _rot_imm(w):
    r = ((w >> 8) & 0xF) * 2; v = w & 0xFF
    return ((v >> r) | (v << (32 - r))) & 0xFFFFFFFF

def adr_refs(d, base):
    """{target VA: [instruction VAs]} for ARM ADR = ADD/SUB Rd, PC, #imm (how most
    ARM compilers reach nearby strings)."""
    refs = {}
    for i in range(0, len(d) - 3, 4):
        w = struct.unpack_from("<I", d, i)[0]
        op = w & 0x0FFF0000
        if op in (0x028F0000, 0x024F0000) and (w >> 28) != 0xF:
            imm = _rot_imm(w)
            t = base + i + 8 + (imm if op == 0x028F0000 else -imm)
            refs.setdefault(t, []).append(base + i)
    return refs

class FW:
    def __init__(self, path, base):
        self.d, self.base = load(path, base)
        self.end = base + len(self.d)
        self.strs = strings(self.d, base)
        self.sstarts = sorted(self.strs)
        self.funcs = prologues(self.d, base)
        self.lit = literal_refs(self.d, base)
        self.adr = adr_refs(self.d, base)
        self.md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
        self.md.skipdata = True   # walk past inline literal pools

    def str_at(self, va):
        i = bisect.bisect_right(self.sstarts, va) - 1
        if i >= 0:
            s0 = self.sstarts[i]; s = self.strs[s0]
            if va < s0 + len(s):
                return s[va - s0:]
        return None

    def refs_to_strings(self):
        """yield (instruction VA, string) for ADR and literal-pool string references"""
        for t, ins in self.adr.items():
            s = self.str_at(t)
            if s:
                for ia in ins: yield ia, s
        for lit_va, ins in self.lit.items():
            v = self.u32(lit_va)
            s = self.str_at(v) if v is not None else None
            if s:
                for ia in ins: yield ia, s

    def u32(self, va):
        o = va - self.base
        return struct.unpack_from("<I", self.d, o)[0] if 0 <= o <= len(self.d) - 4 else None

    def func_of(self, va):
        i = bisect.bisect_right(self.funcs, va) - 1
        return self.funcs[i] if i >= 0 else None

    def string_users(self, pattern):
        """{func VA: set(strings)} for strings matching pattern (regex)."""
        rx = re.compile(pattern); hits = {}
        for ia, s in self.refs_to_strings():
            if rx.search(s):
                hits.setdefault(self.func_of(ia), set()).add(s.strip()[:90])
        return hits

    def _names(self):
        if not hasattr(self, "_nm"):
            from collections import Counter
            c = {}
            for ia, s in self.refs_to_strings():
                m = re.search(r"([A-Za-z_][A-Za-z0-9_]{3,})\(\)", s)
                if m:
                    c.setdefault(self.func_of(ia), Counter())[m.group(1)] += 1
            self._nm = {f: cnt.most_common(1)[0][0] for f, cnt in c.items()}
        return self._nm

    def name_of(self, f):
        return self._names().get(f)

    def find(self, name):
        return [f for f, n in self._names().items() if n == name]

    def dis(self, va, n=None):
        f_next = self.funcs[bisect.bisect_right(self.funcs, va)] if bisect.bisect_right(self.funcs, va) < len(self.funcs) else self.end
        end = va + 4 * n if n else f_next
        code = self.d[va - self.base:end - self.base]
        for ins in self.md.disasm(code, va):
            note = ""
            m = re.search(r"\[pc, #(-?0x[0-9a-f]+|-?\d+)\]", ins.op_str)
            if ins.mnemonic.startswith("ldr") and m:
                lit = ins.address + 8 + int(m.group(1), 0)
                val = self.u32(lit)
                if val is not None:
                    s = self.strs.get(val)
                    note = f"  ; ={val:#x}" + (f' "{s[:70]}"' if s else "")
            if ins.mnemonic in ("add", "sub", "adr") and ", pc, #" in ins.op_str:
                imm = int(ins.op_str.split("#")[1], 0)
                t = ins.address + 8 + (imm if ins.mnemonic != "sub" else -imm)
                s = self.str_at(t)
                if s: note = f'  ; "{s[:70]}"'
            if ins.mnemonic.startswith("bl") and ins.op_str.startswith("#"):
                tgt = int(ins.op_str[1:], 0)
                nm = self.name_of(tgt) if self.base <= tgt < self.end else None
                if nm: note = f"  ; {nm}"
            print(f"{ins.address:08x}: {ins.mnemonic:8} {ins.op_str}{note}")

    def callers(self, tgt):
        out = []
        for i in range(0, len(self.d) - 3, 4):
            w = struct.unpack_from("<I", self.d, i)[0]
            if (w & 0x0F000000) == 0x0B000000 and (w >> 28) != 0xF:   # BL
                off = w & 0xFFFFFF
                if off & 0x800000: off -= 1 << 24
                if self.base + i + 8 + off * 4 == tgt:
                    out.append(self.base + i)
        return out

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image"); ap.add_argument("--base", type=lambda x: int(x, 0), required=True)
    ap.add_argument("--grep"); ap.add_argument("--dis", type=lambda x: int(x, 0))
    ap.add_argument("--dis-name"); ap.add_argument("--len", type=int)
    ap.add_argument("--callers", type=lambda x: int(x, 0))
    a = ap.parse_args()
    fw = FW(a.image, a.base)
    print(f"# {len(fw.strs)} strings, {len(fw.funcs)} function prologues, {len(fw.lit)} literal targets", file=sys.stderr)
    if a.grep:
        for f, ss in sorted(fw.string_users(a.grep).items(), key=lambda x: x[0] or 0):
            print(f"{f:#010x}  {fw.name_of(f) or '?'}")
            for s in sorted(ss): print(f"      \"{s}\"")
    if a.dis_name:
        for f in fw.find(a.dis_name):
            print(f"==== {f:#010x} {a.dis_name}"); fw.dis(f, a.len)
    if a.dis is not None:
        fw.dis(a.dis, a.len)
    if a.callers is not None:
        for c in fw.callers(a.callers):
            f = fw.func_of(c); print(f"{c:#010x} in {f:#010x} {fw.name_of(f) or '?'}")

if __name__ == "__main__":
    main()
