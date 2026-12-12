#!/usr/bin/env python3
"""Read-only probe for the faulty Micron 2200S (finds what makes its controller hang).

Only works on a drive whose model starts with "Micron 2200S"; refuses every other disk.
Sends only a fixed list of read-only nvme-cli commands and plain reads. Never writes to the drive.

Usage (as root):
  sudo python3 nvmeprobe.py info               one pass of every read-only query, then exit
  sudo python3 nvmeprobe.py cycle [secs]       repeat the queries every N s (default 60) until it hangs
  sudo python3 nvmeprobe.py sweep [start_GiB]  read the whole drive in order, logging position
Options: --apst-off  turn off deep power saving first (until unplug/restart)
         --no-smart  leave out the health report (SMART log), the command that hangs
Logs go to probe-<mode>-<time>.log next to this script.
"""
import glob, mmap, os, subprocess, sys, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
MODEL_PREFIX = "Micron 2200S"
# Fixed whitelist: (label, nvme-cli args). All are admin "get"/"identify" commands that only read.
QUERIES = [
    ("id-ctrl",        ["id-ctrl"]),
    ("smart-log",      ["smart-log"]),            # Get Log Page 0x02 (hung today, opcode 0x2)
    ("error-log",      ["error-log", "-e", "16"]),
    ("fw-log",         ["fw-log"]),
    ("self-test-log",  ["self-test-log"]),
    ("feat-power",     ["get-feature", "-f", "0x02", "-H"]),   # current power state
    ("feat-temp",      ["get-feature", "-f", "0x04", "-H"]),   # temperature threshold
    ("feat-apst",      ["get-feature", "-f", "0x0c", "-H"]),   # APST table
]
HUNG_AFTER_S = 150   # kernel gives up on an admin command after ~60 s, then tries resets

def find_drive():
    for c in sorted(glob.glob("/sys/class/nvme/nvme*")):
        try:
            model = open(c + "/model").read().strip()
        except OSError:
            continue
        if model.startswith(MODEL_PREFIX):
            return os.path.basename(c), model
    return None, None

class Log:
    def __init__(self, mode):
        self.path = os.path.join(HERE, time.strftime(f"probe-{mode}-%Y%m%d-%H%M%S.log"))
        self.f = open(self.path, "a")
        uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
        if uid and gid:
            os.chown(self.path, int(uid), int(gid))
    def __call__(self, msg):
        line = time.strftime("%Y-%m-%dT%H:%M:%S ") + msg
        print(line, flush=True)
        self.f.write(line + "\n"); self.f.flush(); os.fsync(self.f.fileno())

def state(ctrl):
    try:
        return open(f"/sys/class/nvme/{ctrl}/state").read().strip()
    except OSError:
        return "gone"

def temp(ctrl):
    for t in glob.glob(f"/sys/class/nvme/{ctrl}/hwmon*/temp1_input"):
        try:
            return int(open(t).read()) // 1000   # note: this itself sends a SMART read
        except OSError:
            pass
    return None

def run_query(log, ctrl, label, args):
    cmd = ["nvme", args[0], f"/dev/{ctrl}"] + args[1:]
    t0 = time.monotonic()
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=HUNG_AFTER_S)
        dt = time.monotonic() - t0
        ok = r.returncode == 0
        log(f"{label:14s} {'ok ' if ok else 'ERR'} {dt*1000:8.1f} ms  state={state(ctrl)}")
        out = (r.stdout if ok else r.stderr).strip()
        for l in out.splitlines()[:60]:
            log("    " + l)
        return ok
    except subprocess.TimeoutExpired:
        log(f"{label:14s} HUNG >{HUNG_AFTER_S} s  state={state(ctrl)}")
        return False

def queries(log, ctrl):
    good = True
    for label, args in QUERIES:
        if label == "smart-log" and "--no-smart" in sys.argv:
            continue
        if state(ctrl) != "live":
            log(f"controller state={state(ctrl)}; stopping"); return False
        good &= run_query(log, ctrl, label, args)
    return good

def sweep(log, ctrl, start_gib):
    ns = sorted(glob.glob(f"/sys/class/nvme/{ctrl}/{ctrl}n*")) or sorted(glob.glob(f"/sys/block/{ctrl}n1"))
    dev = "/dev/" + os.path.basename(ns[0]) if ns else f"/dev/{ctrl}n1"
    size = int(open(f"/sys/block/{os.path.basename(dev)}/size").read()) * 512
    chunk = 4 << 20
    pos = (start_gib << 30) // chunk * chunk
    fd = os.open(dev, os.O_RDONLY | os.O_DIRECT)
    buf = mmap.mmap(-1, chunk)
    progress = {"pos": pos, "t": time.monotonic()}
    stop = threading.Event()

    def watchdog():
        warned = False
        while not stop.wait(5):
            idle = time.monotonic() - progress["t"]
            if idle > 15 and not warned:
                log(f"NO PROGRESS for {idle:.0f} s at byte {progress['pos']} "
                    f"(GiB {progress['pos']/2**30:.3f}, LBA {progress['pos']//512})  state={state(ctrl)}")
                warned = True
            elif idle <= 15:
                warned = False
    threading.Thread(target=watchdog, daemon=True).start()

    log(f"sweep {dev} size={size} start={pos}")
    t_start, last_log = time.monotonic(), 0
    try:
        while pos < size:
            os.preadv(fd, [buf], pos)
            pos += chunk
            progress["pos"], progress["t"] = pos, time.monotonic()
            if pos - last_log >= (1 << 30):
                el = time.monotonic() - t_start
                log(f"read to GiB {pos/2**30:7.2f}  avg {((pos-(start_gib<<30))/2**20)/el:6.0f} MB/s  state={state(ctrl)}")
                last_log = pos
        log("sweep finished: whole drive read without a hang")
    except OSError as e:
        log(f"READ ERROR at byte {pos} (GiB {pos/2**30:.3f}, LBA {pos//512}): {e}  state={state(ctrl)}")
    finally:
        stop.set(); os.close(fd)

def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if not args or args[0] not in ("info", "cycle", "sweep"):
        print(__doc__); sys.exit(1)
    if os.geteuid() != 0:
        sys.exit("Run with sudo.")
    ctrl, model = find_drive()
    if not ctrl:
        sys.exit("No Micron 2200S found. Is the enclosure plugged in and authorized?")
    if state(ctrl) != "live":
        sys.exit(f"{ctrl} is '{state(ctrl)}', not live. Unplug and replug the enclosure, then authorize it.")
    mode = args[0]
    log = Log(mode)
    log(f"probe mode={mode} ctrl={ctrl} model='{model}' fw={open(f'/sys/class/nvme/{ctrl}/firmware_rev').read().strip()}")
    apst = f"/sys/class/nvme/{ctrl}/power/pm_qos_latency_tolerance_us"
    if "--apst-off" in sys.argv:
        open(apst, "w").write("0")
    log(f"pm_qos_latency_tolerance_us={open(apst).read().strip()}  (0 = deep power saving off)")
    t0 = time.monotonic()
    if mode == "info":
        queries(log, ctrl)
    elif mode == "cycle":
        every = int(args[1]) if len(args) > 1 else 60
        n = 0
        while True:
            n += 1
            log(f"--- round {n}, {time.monotonic()-t0:.0f} s since start")
            if not queries(log, ctrl):
                log(f"FAILED in round {n} after {time.monotonic()-t0:.0f} s"); break
            time.sleep(every)
    else:
        sweep(log, ctrl, int(args[1]) if len(args) > 1 else 0)
    log(f"end  state={state(ctrl)}  log={log.path}")

if __name__ == "__main__":
    main()
