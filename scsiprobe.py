#!/usr/bin/env python3
"""scsiprobe.py — read-only SCSI probe over Linux SG_IO (/dev/sgN).

Sends ONLY whitelisted, spec-defined read-only commands (INQUIRY, VPD pages,
TEST UNIT READY, REQUEST SENSE, READ CAPACITY, MODE SENSE, REPORT LUNS,
REPORT SUPPORTED OPCODES, READ BUFFER descriptor). No writes, no vendor
opcodes, no media reads. Any CDB whose opcode is not whitelisted is refused.

Safety guard: before probing, the device's INQUIRY vendor/product must match
--vendor / --product, so it can't be pointed at the OS disk by mistake.

Needs root (sg nodes are root:disk):
  sudo python3 -I scsiprobe.py --vendor Sony --product MHS /dev/sg2 /dev/sg3 | tee out.txt
"""
import argparse, ctypes, fcntl, os, sys

SG_IO = 0x2285
SG_DXFER_NONE, SG_DXFER_FROM_DEV = -1, -3

# opcode -> name. Everything here is read-only per SPC/SBC.
WHITELIST = {
    0x00: "TEST UNIT READY", 0x03: "REQUEST SENSE", 0x12: "INQUIRY",
    0x1A: "MODE SENSE(6)", 0x25: "READ CAPACITY(10)", 0x5A: "MODE SENSE(10)",
    0xA0: "REPORT LUNS", 0xA3: "MAINTENANCE IN", 0x3C: "READ BUFFER",
}
# Extra per-opcode restrictions
def cdb_allowed(cdb):
    op = cdb[0]
    if op not in WHITELIST:
        return False
    if op == 0xA3 and (cdb[1] & 0x1F) != 0x0C:   # only REPORT SUPPORTED OPCODES
        return False
    if op == 0x3C and (cdb[1] & 0x1F) != 0x03:   # only READ BUFFER descriptor mode
        return False
    return True

class SgIoHdr(ctypes.Structure):
    _fields_ = [
        ("interface_id", ctypes.c_int), ("dxfer_direction", ctypes.c_int),
        ("cmd_len", ctypes.c_ubyte), ("mx_sb_len", ctypes.c_ubyte),
        ("iovec_count", ctypes.c_ushort), ("dxfer_len", ctypes.c_uint),
        ("dxferp", ctypes.c_void_p), ("cmdp", ctypes.c_void_p),
        ("sbp", ctypes.c_void_p), ("timeout", ctypes.c_uint),
        ("flags", ctypes.c_uint), ("pack_id", ctypes.c_int),
        ("usr_ptr", ctypes.c_void_p), ("status", ctypes.c_ubyte),
        ("masked_status", ctypes.c_ubyte), ("msg_status", ctypes.c_ubyte),
        ("sb_len_wr", ctypes.c_ubyte), ("host_status", ctypes.c_ushort),
        ("driver_status", ctypes.c_ushort), ("resid", ctypes.c_int),
        ("duration", ctypes.c_uint), ("info", ctypes.c_uint),
    ]

def sg_cmd(fd, cdb, alloc):
    cdb = bytes(cdb)
    if not cdb_allowed(cdb):
        raise PermissionError(f"refused non-whitelisted CDB {cdb.hex()}")
    cbuf = ctypes.create_string_buffer(cdb, len(cdb))
    dbuf = ctypes.create_string_buffer(max(alloc, 1))
    sbuf = ctypes.create_string_buffer(64)
    h = SgIoHdr(interface_id=ord("S"),
                dxfer_direction=SG_DXFER_FROM_DEV if alloc else SG_DXFER_NONE,
                cmd_len=len(cdb), mx_sb_len=64, dxfer_len=alloc,
                dxferp=ctypes.addressof(dbuf) if alloc else None,
                cmdp=ctypes.addressof(cbuf), sbp=ctypes.addressof(sbuf),
                timeout=5000)
    fcntl.ioctl(fd, SG_IO, h)
    data = dbuf.raw[:max(alloc - h.resid, 0)] if alloc else b""
    sense = sbuf.raw[:h.sb_len_wr]
    return h, data, sense

def hexdump(b, indent="    "):
    out = []
    for i in range(0, len(b), 16):
        chunk = b[i:i+16]
        asc = "".join(chr(c) if 32 <= c < 127 else "." for c in chunk)
        out.append(f"{indent}{i:04x}: {chunk.hex(' '):<48} {asc}")
    return "\n".join(out)

def decode_sense(s):
    if len(s) < 3:
        return ""
    if s[0] & 0x7F in (0x70, 0x71):
        key, asc, ascq = s[2] & 0x0F, s[12] if len(s) > 12 else 0, s[13] if len(s) > 13 else 0
    else:
        key, asc, ascq = s[1] & 0x0F, s[2], s[3] if len(s) > 3 else 0
    names = {0: "NO SENSE", 2: "NOT READY", 5: "ILLEGAL REQUEST", 6: "UNIT ATTENTION"}
    return f"key={key:x}({names.get(key, '?')}) asc={asc:02x} ascq={ascq:02x}"

def run(fd, label, cdb, alloc):
    try:
        h, data, sense = sg_cmd(fd, cdb, alloc)
    except PermissionError as e:
        print(f"[{label}] {e}"); return None
    except OSError as e:
        print(f"[{label}] ioctl error: {e}"); return None
    ok = h.status == 0 and h.host_status == 0 and h.driver_status in (0,)
    print(f"[{label}] cdb={bytes(cdb).hex()} status={h.status:#x} host={h.host_status:#x} "
          f"drv={h.driver_status:#x} len={len(data)} {'OK' if ok else 'FAIL ' + decode_sense(sense)}")
    if data and ok:
        print(hexdump(data))
    return data if ok else None

def probe(path, want_vendor, want_product):
    print(f"\n==================== {path}")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        std = run(fd, "INQUIRY std 36", [0x12, 0, 0, 0, 36, 0], 36)
        if not std or len(std) < 32:
            print("  no INQUIRY data — refusing to continue"); return
        vendor = std[8:16].decode("ascii", "replace").strip()
        product = std[16:32].decode("ascii", "replace").strip()
        rev = std[32:36].decode("ascii", "replace").strip()
        print(f"  vendor={vendor!r} product={product!r} rev={rev!r} "
              f"pdt={std[0]&0x1f} rmb={std[1]>>7} ver={std[2]} fmt={std[3]&0xf} addlen={std[4]}")
        if not (vendor.startswith(want_vendor) and product.startswith(want_product)):
            print(f"  GUARD: expected {want_vendor}/{want_product} — refusing to probe this device"); return

        run(fd, "INQUIRY std 96", [0x12, 0, 0, 0, 96, 0], 96)
        run(fd, "TEST UNIT READY", [0x00, 0, 0, 0, 0, 0], 0)
        run(fd, "REQUEST SENSE", [0x03, 0, 0, 0, 18, 0], 18)
        pages = run(fd, "VPD 00 supported", [0x12, 1, 0x00, 0, 255, 0], 255)
        if pages and len(pages) >= 4:
            plist = list(pages[4:4 + pages[3]])
            print(f"  VPD pages listed: {[hex(p) for p in plist]}")
            for p in plist:
                if p:
                    run(fd, f"VPD {p:02x}", [0x12, 1, p, 0, 255, 0], 255)
        else:  # try the common ones anyway
            for p in (0x80, 0x83):
                run(fd, f"VPD {p:02x} (unlisted)", [0x12, 1, p, 0, 255, 0], 255)
        run(fd, "READ CAPACITY(10)", [0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0], 8)
        for pc, name in ((0, "current"), (1, "changeable"), (2, "default"), (3, "saved")):
            run(fd, f"MODE SENSE(6) all {name}", [0x1A, 0x00, (pc << 6) | 0x3F, 0, 255, 0], 255)
        run(fd, "MODE SENSE(10) all current", [0x5A, 0, 0x3F, 0, 0, 0, 0, 0x01, 0x00, 0], 256)
        run(fd, "REPORT LUNS", [0xA0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x00, 0, 0], 256)
        run(fd, "REPORT SUPPORTED OPCODES", [0xA3, 0x0C, 0, 0, 0, 0, 0, 0, 0x08, 0x00, 0, 0], 2048)
        run(fd, "READ BUFFER descriptor", [0x3C, 0x03, 0, 0, 0, 0, 0, 0, 4, 0], 4)
    finally:
        os.close(fd)

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--vendor", required=True, help="required INQUIRY vendor prefix (guard)")
    ap.add_argument("--product", required=True, help="required INQUIRY product prefix (guard)")
    ap.add_argument("devices", nargs="+", help="/dev/sgN nodes")
    a = ap.parse_args()
    for d in a.devices:
        if not d.startswith("/dev/sg"):
            sys.exit(f"{d}: only /dev/sgN nodes are accepted")
        probe(d, a.vendor, a.product)

if __name__ == "__main__":
    main()
