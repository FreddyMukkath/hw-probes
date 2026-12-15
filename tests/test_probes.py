#!/usr/bin/env python3
"""The probes promise to send read-only commands only. These tests check that they refuse the
rest, without any hardware. Needs pyusb and capstone. Run: python3 tests/test_probes.py"""
import os, struct, sys, tempfile, unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import fwmap, nvmeprobe, s1probe, scsiprobe


class S1(unittest.TestCase):
    def setUp(self):
        self.s1 = s1probe.S1.__new__(s1probe.S1)      # no USB device
        self.s1.ep_out = mock.Mock()

    def test_only_hello_is_sent(self):
        for cmd in range(256):
            if cmd != 0x01:
                with self.assertRaises(SystemExit):
                    self.s1.send(cmd)
        self.s1.ep_out.write.assert_not_called()
        self.s1.send(0x01)
        self.s1.ep_out.write.assert_called_once()

    def test_packet_layout(self):
        self.assertEqual(s1probe.build(0x01).hex(), "000000010000000300000000" + "09" + "00000000")


class Scsi(unittest.TestCase):
    def test_only_read_only_opcodes(self):
        allowed = {op for op in range(256) if scsiprobe.cdb_allowed(bytes([op]) + bytes(15))}
        # MAINTENANCE IN and READ BUFFER also need the right service action or mode, tested below
        self.assertEqual(allowed, {0x00, 0x03, 0x12, 0x1A, 0x25, 0x5A, 0xA0})

    def test_modes(self):
        self.assertTrue(scsiprobe.cdb_allowed([0xA3, 0x0C]))     # REPORT SUPPORTED OPCODES
        self.assertTrue(scsiprobe.cdb_allowed([0x3C, 0x03]))     # READ BUFFER, descriptor
        self.assertEqual([m for m in range(32) if scsiprobe.cdb_allowed([0x3C, m])], [0x03])
        self.assertEqual([m for m in range(32) if scsiprobe.cdb_allowed([0xA3, m])], [0x0C])

    def test_refused_before_reaching_the_device(self):
        with mock.patch.object(scsiprobe.fcntl, "ioctl") as ioctl:
            for op in (0x04, 0x0A, 0x15, 0x2A, 0x3B, 0x42, 0x55, 0x8A, 0xC1):   # format, writes, unmap, vendor
                with self.assertRaises(PermissionError):
                    scsiprobe.sg_cmd(-1, bytes([op]) + bytes(9), 0)
            ioctl.assert_not_called()


class Nvme(unittest.TestCase):
    def test_queries_only_read(self):
        ok = {"id-ctrl", "smart-log", "error-log", "fw-log", "self-test-log", "get-feature"}
        self.assertLessEqual({args[0] for _, args in nvmeprobe.QUERIES}, ok)


class Fwmap(unittest.TestCase):
    def test_finds_the_function_that_uses_a_string(self):
        base = 0x10000
        code = struct.pack("<4I", 0xE92D4010,      # push {r4, lr}
                           0xE59F0000,             # ldr r0, [pc]      -> the word at +0x0c
                           0xE8BD8010,             # pop {r4, pc}
                           base + 0x10)            # address of the string
        with tempfile.NamedTemporaryFile(suffix=".bin") as f:
            f.write(code + b"fmt_demo_parse() failed\0"); f.flush()
            fw = fwmap.FW(f.name, base)
            users = fw.string_users("fmt_demo")
        self.assertEqual(list(users), [base])
        self.assertIn("fmt_demo_parse() failed", next(iter(users.values())))


if __name__ == "__main__":
    unittest.main()
