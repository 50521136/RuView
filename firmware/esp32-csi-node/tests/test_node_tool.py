import importlib.util
import struct
import unittest
from pathlib import Path


TOOL_PATH = Path(__file__).resolve().parents[1] / "node_tool.py"
SPEC = importlib.util.spec_from_file_location("node_tool", TOOL_PATH)
node_tool = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(node_tool)


def mark_written(page: bytearray, slot: int) -> None:
    bit = slot * 2
    page[32 + bit // 8] &= ~(1 << (bit % 8))


def make_entry(ns: int, item_type: int, key: str, data: bytes, span: int = 1) -> bytearray:
    entry = bytearray(b"\xff") * 32
    entry[0] = ns
    entry[1] = item_type
    entry[2] = span
    entry[3] = 0xFF
    entry[8:24] = b"\x00" * 16
    entry[8:8 + len(key.encode("utf-8"))] = key.encode("utf-8")
    entry[24:24 + len(data)] = data
    return entry


def sample_nvs() -> bytes:
    page = bytearray(b"\xff") * 4096
    struct.pack_into("<II", page, 0, node_tool.NVS_PAGE_ACTIVE, 0)
    page[8] = 0xFE

    entries = [
        make_entry(0, node_tool.NVS_U8, "csi_cfg", b"\x01"),
        make_entry(1, node_tool.NVS_STRING, "ssid", b"\x04\x00\xff\xff", span=2),
        b"lab\x00" + b"\xff" * 28,
        make_entry(1, node_tool.NVS_U16, "target_port", struct.pack("<H", 5005)),
        make_entry(1, node_tool.NVS_U8, "node_id", b"\x07"),
    ]
    for slot, entry in enumerate(entries):
        offset = 64 + slot * 32
        page[offset:offset + 32] = entry
        mark_written(page, slot)
    return bytes(page)


class NvsParserTests(unittest.TestCase):
    def test_reads_namespace_strings_and_primitives(self):
        values = node_tool.parse_nvs_partition(sample_nvs())
        self.assertEqual(values["ssid"], "lab")
        self.assertEqual(values["target_port"], 5005)
        self.assertEqual(values["node_id"], 7)

    def test_ignores_other_namespace(self):
        raw = bytearray(sample_nvs())
        raw[64 + 32] = 2
        values = node_tool.parse_nvs_partition(bytes(raw))
        self.assertNotIn("ssid", values)
        self.assertEqual(values["target_port"], 5005)

    def test_rejects_invalid_partition_size(self):
        with self.assertRaises(ValueError):
            node_tool.parse_nvs_partition(b"\xff" * 100)


class TargetHostValidationTests(unittest.TestCase):
    def test_accepts_ipv4_and_dns_host_name(self):
        node_tool._validate_attrs({"target_ip": "192.168.1.20"})
        node_tool._validate_attrs({"target_ip": "collector.example.com"})
        node_tool._validate_attrs({"target_ip": "collector.example.com."})

    def test_rejects_invalid_dns_host_name(self):
        with self.assertRaises(ValueError):
            node_tool._validate_attrs({"target_ip": "https://collector.example.com"})
        with self.assertRaises(ValueError):
            node_tool._validate_attrs({"target_ip": "bad host"})

    def test_rejects_ipv6_for_ipv4_only_firmware(self):
        with self.assertRaises(ValueError):
            node_tool._validate_attrs({"target_ip": "2001:db8::1"})


if __name__ == "__main__":
    unittest.main()
