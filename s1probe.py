#!/usr/bin/env python3
"""s1probe — READ-ONLY Sony S1 flash-mode probe (bootloader/loader info, rooting status).

Protocol (from Androxyde/Flashtool S1Packet/S1Command/BytesUtil):
  packet = CMD(u32 BE) FLAGS(u32 BE) LEN(u32 BE) HDRSUM(u8) DATA[LEN] CRC32(DATA, u32 BE)
  HDRSUM = (xor of the 12 header bytes + 7) & 0xFF ; CRC trailer is sent even when LEN == 0.
  On connect the loader sends an unsolicited packet whose data is "KEY=VAL;KEY=VAL;...".
  CMD01 (hello) returns the same info. Flashtool: ROOTING_STATUS missing => UNROOTABLE;
  VER starting with "r" => ROOTED.

Safety: only CMD01 may ever be sent (enforced in send()). No TA access, no flashing, no reset.

Usage: phone OFF -> hold Volume Down -> plug USB (green LED, USB 0fce:adde).
  python3 s1probe.py [--save DIR]          (needs pyusb; sudo or a udev rule for 0fce:adde)
"""
import argparse, binascii, os, struct, sys, time

import usb.core, usb.util

VID, PID_FLASH = 0x0FCE, 0xADDE
ALLOWED_CMDS = {0x01}  # hello / loader info — read-only
SENSITIVE = ("IMEI", "MSN", "OTP_DATA", "IDCODE", "PLF_ROOT", "S1_ROOT", "PHONE_ID", "UNIQUE_DEV_ID")
# Note: MSM8939-era S1 boot (PROT_VER 04) announces IGNORE_CRC=HDR,DATA and sends a non-CRC32 trailer;
# a data-CRC mismatch is expected there and the data is still valid.


def hdrsum(h12: bytes) -> int:
    x = 0
    for b in h12:
        x ^= b
    return (x + 7) & 0xFF


def build(cmd: int, data: bytes = b"", flags: int = 3) -> bytes:
    h = struct.pack(">III", cmd, flags, len(data))
    return h + bytes([hdrsum(h)]) + data + struct.pack(">I", binascii.crc32(data) & 0xFFFFFFFF)


class S1:
    def __init__(self, dev):
        self.dev = dev
        try:
            if dev.is_kernel_driver_active(0):
                dev.detach_kernel_driver(0)
        except (NotImplementedError, usb.core.USBError):
            pass
        dev.set_configuration()
        intf = dev.get_active_configuration()[(0, 0)]
        usb.util.claim_interface(dev, intf)
        d = usb.util.endpoint_direction
        self.ep_in = usb.util.find_descriptor(intf, custom_match=lambda e: d(e.bEndpointAddress) == usb.util.ENDPOINT_IN)
        self.ep_out = usb.util.find_descriptor(intf, custom_match=lambda e: d(e.bEndpointAddress) == usb.util.ENDPOINT_OUT)
        if not self.ep_in or not self.ep_out:
            raise SystemExit("bulk endpoints not found on interface 0")

    def send(self, cmd: int, data: bytes = b""):
        if cmd not in ALLOWED_CMDS:
            raise SystemExit(f"refusing to send non-read-only command 0x{cmd:02x}")
        self.ep_out.write(build(cmd, data), timeout=5000)

    def read(self, timeout=5000):
        buf = bytearray()
        need = 13
        while len(buf) < need:
            buf += bytes(self.ep_in.read(512 * 1024, timeout=timeout))
            if len(buf) >= 13:
                cmd, flags, ln = struct.unpack(">III", buf[:12])
                need = 13 + ln + 4
        cmd, flags, ln = struct.unpack(">III", buf[:12])
        if buf[12] != hdrsum(bytes(buf[:12])):
            raise SystemExit(f"header checksum mismatch: {bytes(buf[:13]).hex()}")
        data = bytes(buf[13:13 + ln])
        trailer = bytes(buf[13 + ln:17 + ln])
        self.last_raw = bytes(buf)
        crc = struct.unpack(">I", trailer)[0]
        if crc != binascii.crc32(data) & 0xFFFFFFFF:
            import zlib
            cands = {
                "crc32(data) BE": struct.pack(">I", binascii.crc32(data) & 0xFFFFFFFF),
                "crc32(data) LE": struct.pack("<I", binascii.crc32(data) & 0xFFFFFFFF),
                "crc32(hdr13+data) BE": struct.pack(">I", binascii.crc32(bytes(buf[:13]) + data) & 0xFFFFFFFF),
                "adler32(data) BE": struct.pack(">I", zlib.adler32(data) & 0xFFFFFFFF),
            }
            print(f"!! CRC mismatch: total read {len(buf)} bytes, LEN={ln}, trailer={trailer.hex()}")
            for k, v in cands.items():
                print(f"   {k:<22} {v.hex()} {'<= MATCH' if v == trailer else ''}")
            print(f"   header: {bytes(buf[:13]).hex()}")
            print(f"   extra bytes after trailer: {len(buf) - (17 + ln)}")
            self.crc_ok = False
        else:
            self.crc_ok = True
        return cmd, flags, data


def parse(info: str) -> dict:
    out = {}
    for item in info.split(";"):
        if "=" in item:
            k, v = item.split("=", 1)
            out[k.strip()] = v.replace('"', "").strip()
    return out


def mask(k, v):
    if any(k.startswith(s) for s in SENSITIVE) and len(v) > 6:
        return v[:3] + "…" + v[-3:]
    return v


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--save", help="directory to write the raw (unmasked) loader info to")
    ap.add_argument("--wait", type=int, default=60, help="seconds to wait for the phone in flash mode")
    ap.add_argument("--fresh", action="store_true", help="if already in flash mode, wait for unplug + replug first")
    a = ap.parse_args()

    if a.fresh and usb.core.find(idVendor=VID, idProduct=PID_FLASH):
        print("Phone is already in flash mode (its hello was likely consumed). Unplug it…")
        while usb.core.find(idVendor=VID, idProduct=PID_FLASH):
            time.sleep(0.3)
        print("Unplugged.")
    print(f"Waiting up to {a.wait}s for {VID:04x}:{PID_FLASH:04x} (phone off, hold Vol-Down, plug in)…")
    dev = None
    for _ in range(a.wait * 2):
        dev = usb.core.find(idVendor=VID, idProduct=PID_FLASH)
        if dev:
            break
        time.sleep(0.5)
    if not dev:
        other = usb.core.find(idVendor=VID)
        sys.exit(f"not found (Sony device present as {other.idProduct:04x}, not flash mode)" if other else "not found")

    s1 = S1(dev)
    try:
        cmd, flags, data = s1.read(timeout=3000)  # unsolicited info on connect
        src = "unsolicited"
    except usb.core.USBTimeoutError:
        s1.send(0x01)
        cmd, flags, data = s1.read()
        src = "CMD01"
    usb.util.dispose_resources(dev)

    text = data.decode("latin-1", "replace").rstrip("\0")
    info = parse(text)
    if a.save:
        os.makedirs(a.save, exist_ok=True)
        with open(os.path.join(a.save, f"s1_raw_{time.strftime('%Y%m%d-%H%M%S')}.bin"), "wb") as f:
            f.write(s1.last_raw)
    ign = "DATA" in info.get("IGNORE_CRC", "")
    crc_state = "ok" if s1.crc_ok else ("not used by this loader (IGNORE_CRC=DATA)" if ign else "MISMATCH (data shown unverified)")
    print(f"\nReply ({src}): cmd=0x{cmd:02x} flags=0x{flags:x} len={len(data)} error={'yes' if not flags & 1 else 'no'}"
          f" crc={crc_state}")
    for k in sorted(info):
        print(f"  {k:<22} {mask(k, info[k])}")

    rs = info.get("ROOTING_STATUS")
    if info.get("VER", "").startswith("r"):
        verdict = "ROOTED (bootloader already unlocked)"
    elif rs:
        verdict = rs
    else:
        verdict = "UNROOTABLE (no ROOTING_STATUS key — Flashtool's default interpretation)"
    print(f"\n==> Rooting status: {verdict}")

    if a.save:
        os.makedirs(a.save, exist_ok=True)
        p = os.path.join(a.save, f"s1_loaderinfo_{time.strftime('%Y%m%d-%H%M%S')}.txt")
        with open(p, "w") as f:
            f.write(text + "\n")
        print(f"Raw info saved (contains IMEI — keep private): {p}")
    print("Done. Unplug the phone, then power it on normally.")


if __name__ == "__main__":
    main()
