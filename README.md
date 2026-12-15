# hw-probes: small read-only hardware probes

[![checks](https://github.com/FreddyMukkath/hw-probes/actions/workflows/checks.yml/badge.svg)](https://github.com/FreddyMukkath/hw-probes/actions/workflows/checks.yml)

Tools I use to look at old devices before deciding whether to change anything. Each one only sends a fixed
list of read-only commands and refuses anything else, or refuses a device that isn't the expected one.
Python 3, Linux.

| Tool | What it does | Needs |
|---|---|---|
| [`s1probe.py`](s1probe.py) | Sony Xperia **S1 flash mode** (the loader you reach with Volume Down + USB, `0fce:adde`): prints the loader's info (`KEY=VALUE` list) and the bootloader rooting status. Only ever sends `CMD01` ("hello"); no TA access, no flashing, no reset. | `pyusb`; sudo or a udev rule |
| [`scsiprobe.py`](scsiprobe.py) | **SCSI over SG_IO** (`/dev/sgN`): INQUIRY, VPD pages, TEST UNIT READY, REQUEST SENSE, READ CAPACITY, MODE SENSE (current/changeable/default/saved), REPORT LUNS, REPORT SUPPORTED OPCODES, READ BUFFER descriptor. Any other opcode is refused. Checks the INQUIRY vendor/product against `--vendor`/`--product` first, so it can't be pointed at the wrong disk. Useful on USB cameras, MP3 players and other mass-storage gadgets. | root |
| [`nvmeprobe.py`](nvmeprobe.py) | **NVMe** drive that hangs: repeats a fixed list of read-only `nvme-cli` queries, or reads the whole drive in order, logging where it stops. Written for a Micron 2200S and refuses any other model (edit `MODEL_PREFIX` to reuse it). `--apst-off` turns off deep power saving until the drive is unplugged. | root, `nvme-cli` |
| [`fwmap.py`](fwmap.py) | **Raw ARM (A32) firmware** without symbols: finds strings, the functions that load them (PC-relative `LDR` and `ADR`), names functions after those strings, disassembles by name or address, lists `BL` callers. Good for firmware that logs its own function names. | `capstone` |

Examples:

```bash
python3 s1probe.py --save out/
sudo python3 -I scsiprobe.py --vendor Sony --product MHS /dev/sg2 /dev/sg3 | tee out.txt
sudo python3 nvmeprobe.py info
python3 fwmap.py MAIN.bin --base 0xc0100000 --grep isodemux
```

Where they were used:
- `s1probe.py`: checking whether a Sony Xperia M4 Aqua's bootloader can be unlocked (it couldn't:
  `ROOTING_STATUS` absent).
- `scsiprobe.py` and `fwmap.py`: the Sony Bloggie 3D, see [bloggie3d](https://github.com/FreddyMukkath/bloggie3d).
- `nvmeprobe.py`: a Micron 2200S whose controller hung within minutes. A full NVMe Format NVM cured it.

Read-only means no writes from these tools. It can't promise a buggy device won't misbehave when asked an
ordinary question. Run them on hardware you own.

## Licence

GPL-3.0 (see `LICENSE`). `s1probe.py`'s packet format comes from
[Flashtool](https://github.com/Androxyde/Flashtool) (GPL-3.0), which is credited in the file.

Made with Claude Code (Anthropic) as a pair programmer.
