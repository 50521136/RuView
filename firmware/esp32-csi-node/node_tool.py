#!/usr/bin/env python3
"""Read and write an ESP32 CSI node's identity and runtime configuration.

The firmware stores runtime settings in the ``csi_cfg`` NVS namespace. This
tool reads that partition directly over esptool, so the displayed values are
device-authoritative rather than a copy of the host-side provisioning state.

Examples:
    python node_tool.py info --port COM9
    python node_tool.py write --port COM9 --ssid MyWiFi \
        --password secret --target-ip collector.example.com --node-id 1 --yes
    python node_tool.py write --port COM9 --config node.json --yes
"""

from __future__ import annotations

import argparse
import copy
import ipaddress
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import provision


NVS_PAGE_SIZE = 4096
NVS_PARTITION_OFFSET = provision.NVS_PARTITION_OFFSET
NVS_PARTITION_SIZE = provision.NVS_PARTITION_SIZE
NVS_PAGE_ACTIVE = 0xFFFFFFFE
NVS_PAGE_FULL = 0xFFFFFFFC
NVS_BITMAP_WRITTEN = 0b10

NVS_U8 = 0x01
NVS_I8 = 0x11
NVS_U16 = 0x02
NVS_I16 = 0x12
NVS_U32 = 0x04
NVS_I32 = 0x14
NVS_U64 = 0x08
NVS_I64 = 0x18
NVS_STRING = 0x21
NVS_BLOB = 0x41
NVS_BLOB_DATA = 0x42
NVS_BLOB_INDEX = 0x48

SENSITIVE_KEYS = {"password", "seed_token"}
TARGET_HOST_MAX_BYTES = 253
CONFIG_FIELDS = set(provision.MERGEABLE_ATTRS)
CONFIG_ALIASES = {
    "server_ip": "target_ip",
    "server_port": "target_port",
    "id": "node_id",
    "tdm_nodes": "tdm_total",
    "csi_channel": "channel",
    "zone_name": "zone",
}


def _bitmap_state(page: bytes, slot: int) -> int:
    bit = slot * 2
    return (page[32 + bit // 8] >> (bit % 8)) & 0x03


def _entry_key(entry: bytes) -> str:
    return entry[8:24].split(b"\0", 1)[0].decode("utf-8", errors="replace")


def _entry_payload(page: bytes, slot: int, span: int) -> bytes:
    """Return the raw continuation slots following an entry header."""
    if span < 1 or slot + span > 126:
        raise ValueError(f"invalid NVS entry span {span} at slot {slot}")
    start = 64 + (slot + 1) * 32
    end = 64 + (slot + span) * 32
    return page[start:end]


def _decode_primitive(entry: bytes) -> Any:
    data = entry[24:32]
    formats = {
        NVS_U8: "<B",
        NVS_I8: "<b",
        NVS_U16: "<H",
        NVS_I16: "<h",
        NVS_U32: "<I",
        NVS_I32: "<i",
        NVS_U64: "<Q",
        NVS_I64: "<q",
    }
    fmt = formats.get(entry[1])
    if fmt is None:
        raise ValueError(f"unsupported NVS primitive type 0x{entry[1]:02x}")
    return struct.unpack_from(fmt, data)[0]


def _decode_variable(entry: bytes, payload: bytes) -> bytes:
    length = struct.unpack_from("<H", entry, 24)[0]
    return payload[:length]


def parse_nvs_partition(raw: bytes, namespace: str = "csi_cfg") -> dict[str, Any]:
    """Parse the supported ESP-IDF NVS entry types from a partition image."""
    if len(raw) == 0 or len(raw) % NVS_PAGE_SIZE != 0:
        raise ValueError("NVS image size must be a non-zero multiple of 4096")

    pages: list[tuple[int, int, bytes]] = []
    for page_number in range(len(raw) // NVS_PAGE_SIZE):
        page = raw[page_number * NVS_PAGE_SIZE:(page_number + 1) * NVS_PAGE_SIZE]
        state, sequence = struct.unpack_from("<II", page, 0)
        if state in (NVS_PAGE_ACTIVE, NVS_PAGE_FULL):
            pages.append((sequence, page_number, page))
    pages.sort(key=lambda item: (item[0], item[1]))

    entries: list[dict[str, Any]] = []
    namespace_indexes: dict[int, str] = {}
    for sequence, page_number, page in pages:
        slot = 0
        while slot < 126:
            if _bitmap_state(page, slot) != NVS_BITMAP_WRITTEN:
                slot += 1
                continue
            offset = 64 + slot * 32
            entry = page[offset:offset + 32]
            if entry == b"\xff" * 32:
                slot += 1
                continue

            span = entry[2]
            if span == 0 or slot + span > 126:
                slot += 1
                continue
            item = {
                "sequence": sequence,
                "page": page_number,
                "slot": slot,
                "ns": entry[0],
                "type": entry[1],
                "span": span,
                "chunk": entry[3],
                "key": _entry_key(entry),
                "entry": entry,
                "payload": _entry_payload(page, slot, span),
            }
            entries.append(item)
            if entry[0] == 0 and entry[1] == NVS_U8 and item["key"]:
                namespace_indexes[int(entry[24])] = item["key"]
            slot += span

    blob_chunks: dict[tuple[int, str], dict[int, bytes]] = {}
    for item in entries:
        if item["type"] != NVS_BLOB_DATA:
            continue
        chunk_size = struct.unpack_from("<H", item["entry"], 24)[0]
        key = (item["ns"], item["key"])
        blob_chunks.setdefault(key, {})[item["chunk"]] = item["payload"][:chunk_size]

    values: dict[tuple[int, str], Any] = {}
    for item in entries:
        item_type = item["type"]
        if item_type in (NVS_BLOB_DATA,):
            continue
        key = (item["ns"], item["key"])
        try:
            if item_type in (NVS_U8, NVS_I8, NVS_U16, NVS_I16,
                             NVS_U32, NVS_I32, NVS_U64, NVS_I64):
                value = _decode_primitive(item["entry"])
            elif item_type == NVS_STRING:
                value = _decode_variable(item["entry"], item["payload"]).rstrip(b"\0").decode(
                    "utf-8", errors="replace"
                )
            elif item_type == NVS_BLOB:
                value = _decode_variable(item["entry"], item["payload"])
            elif item_type == NVS_BLOB_INDEX:
                total_size = struct.unpack_from("<I", item["entry"], 24)[0]
                chunk_count = item["entry"][28]
                start_chunk = item["entry"][29]
                chunks = blob_chunks.get(key, {})
                value = b"".join(chunks[start_chunk + i] for i in range(chunk_count))[:total_size]
            else:
                continue
        except (KeyError, struct.error, UnicodeError, ValueError):
            continue
        values[key] = value

    wanted_indexes = {
        index for index, name in namespace_indexes.items() if name == namespace
    }
    return {
        key: value
        for (ns_index, key), value in values.items()
        if ns_index in wanted_indexes
    }


def _run_esptool(arguments: list[str]) -> str:
    command = [sys.executable, "-m", "esptool", *arguments]
    result = subprocess.run(
        command,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if result.returncode != 0:
        raise RuntimeError(result.stdout.strip() or "esptool failed")
    return result.stdout


def read_nvs_from_device(port: str, chip: str, baud: int) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="ruview-node-") as temp_dir:
        dump_path = str(Path(temp_dir) / "nvs.bin")
        _run_esptool([
            "--silent", "--chip", chip, "--port", port, "--baud", str(baud),
            "read-flash", hex(NVS_PARTITION_OFFSET), hex(NVS_PARTITION_SIZE), dump_path,
        ])
        return parse_nvs_partition(Path(dump_path).read_bytes())


def _read_image_info(port: str, chip: str, baud: int) -> dict[str, str]:
    with tempfile.TemporaryDirectory(prefix="ruview-node-") as temp_dir:
        image_path = str(Path(temp_dir) / "app.bin")
        _run_esptool([
            "--silent", "--chip", chip, "--port", port, "--baud", str(baud),
            "read-flash", "0x20000", "0x200000", image_path,
        ])
        output = _run_esptool(["image-info", image_path])

    labels = (
        "Image version", "Entry point", "Segments", "Flash size", "Flash freq",
        "Flash mode", "Project name", "App version", "Compile time", "ESP-IDF",
        "ELF file SHA256", "Checksum", "Validation hash",
    )
    info: dict[str, str] = {}
    for line in output.splitlines():
        for label in labels:
            prefix = f"{label}:"
            if line.strip().startswith(prefix):
                info[label.lower().replace(" ", "_").replace("-", "_")] = line.split(":", 1)[1].strip()
                break
    return info


def _parse_esptool_info(output: str) -> dict[str, str]:
    patterns = {
        "chip_type": r"^Chip type:\s*(.+)$",
        "features": r"^Features:\s*(.+)$",
        "crystal_frequency": r"^Crystal frequency:\s*(.+)$",
        "usb_mode": r"^USB mode:\s*(.+)$",
        "mac": r"^MAC:\s*([0-9a-f:]+)$",
        "manufacturer": r"^Manufacturer:\s*(.+)$",
        "device": r"^Device:\s*(.+)$",
        "flash_size": r"^Detected flash size:\s*(.+)$",
    }
    info: dict[str, str] = {}
    for line in output.splitlines():
        line = line.strip()
        for name, pattern in patterns.items():
            match = re.match(pattern, line, re.IGNORECASE)
            if match:
                info[name] = match.group(1).strip()
    return info


def _read_hardware_info(port: str, chip: str, baud: int) -> dict[str, dict[str, str]]:
    chip_info = _parse_esptool_info(
        _run_esptool(["--chip", chip, "--port", port, "chip-id"])
    )
    flash_info = _parse_esptool_info(
        _run_esptool(["--chip", chip, "--port", port, "flash-id"])
    )
    return {"chip": chip_info, "flash": flash_info, "firmware": _read_image_info(port, chip, baud)}


def _display_value(key: str, value: Any, show_secrets: bool) -> Any:
    if key in SENSITIVE_KEYS and not show_secrets:
        return "(set)" if value else "(empty)"
    if isinstance(value, bytes):
        if key == "filter_mac" and len(value) == 6:
            return ":".join(f"{byte:02x}" for byte in value)
        if key == "chan_list":
            return list(value)
        return value.hex()
    return value


def _display_config(config: dict[str, Any], show_secrets: bool) -> dict[str, Any]:
    return {
        key: _display_value(key, value, show_secrets)
        for key, value in sorted(config.items())
    }


def _nvs_to_provision_attrs(config: dict[str, Any]) -> dict[str, Any]:
    attrs: dict[str, Any] = {}
    direct = {
        "ssid": "ssid", "password": "password", "target_ip": "target_ip",
        "target_port": "target_port", "node_id": "node_id", "tdm_slot": "tdm_slot",
        "tdm_nodes": "tdm_total", "edge_tier": "edge_tier",
        "pres_thresh": "pres_thresh", "fall_thresh": "fall_thresh",
        "vital_win": "vital_win", "vital_int": "vital_int",
        "subk_count": "subk_count", "dwell_ms": "hop_dwell",
        "seed_url": "seed_url", "seed_token": "seed_token",
        "swarm_hb": "swarm_hb", "swarm_ingest": "swarm_ingest",
    }
    for source, target in direct.items():
        if source in config:
            attrs[target] = config[source]
    if "csi_channel" in config:
        attrs["channel"] = config["csi_channel"]
    if "zone_name" in config:
        attrs["zone"] = config["zone_name"]
    if "filter_mac" in config:
        attrs["filter_mac"] = _display_value("filter_mac", config["filter_mac"], True)
    if "chan_list" in config:
        channels = config["chan_list"]
        if isinstance(channels, bytes):
            channels = list(channels)
        attrs["hop_channels"] = ",".join(str(channel) for channel in channels)
    return attrs


def _empty_provision_args() -> argparse.Namespace:
    values = {name: None for name in provision.MERGEABLE_ATTRS}
    values["hop_dwell"] = 200
    return argparse.Namespace(**values)


def _normalise_update(key: str, value: Any) -> tuple[str, Any]:
    key = CONFIG_ALIASES.get(key, key)
    if key not in CONFIG_FIELDS:
        raise ValueError(f"unsupported configuration key: {key}")
    if key == "hop_channels" and isinstance(value, list):
        value = ",".join(str(item) for item in value)
    return key, value


def _load_updates(args: argparse.Namespace) -> dict[str, Any]:
    updates: dict[str, Any] = {}
    if args.config:
        config_path = Path(args.config)
        data = json.loads(config_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("configuration JSON must contain an object")
        for key, value in data.items():
            if value is not None:
                normal_key, normal_value = _normalise_update(key, value)
                updates[normal_key] = normal_value
    for key in CONFIG_FIELDS:
        value = getattr(args, key, None)
        if value is not None:
            updates[key] = value
    return updates


def _validate_attrs(attrs: dict[str, Any]) -> None:
    string_limits = {
        "ssid": 32, "password": 64, "target_ip": TARGET_HOST_MAX_BYTES,
        "seed_url": 63, "seed_token": 63, "zone": 15,
    }
    for key, limit in string_limits.items():
        if key in attrs and attrs[key] is not None:
            if not isinstance(attrs[key], str) or len(attrs[key].encode("utf-8")) > limit:
                raise ValueError(f"{key} must be a UTF-8 string of at most {limit} bytes")
    if "target_ip" in attrs and attrs["target_ip"]:
        target = attrs["target_ip"]
        try:
            parsed = ipaddress.ip_address(target)
        except ValueError:
            hostname = target[:-1] if target.endswith(".") else target
            if not hostname or len(hostname.encode("ascii", errors="ignore")) != len(hostname):
                raise ValueError("target_ip must be an IPv4 address or DNS host name")
            labels = hostname.split(".")
            if len(hostname) > TARGET_HOST_MAX_BYTES or any(
                not label
                or len(label) > 63
                or label[0] == "-"
                or label[-1] == "-"
                or not re.fullmatch(r"[A-Za-z0-9-]+", label)
                for label in labels
            ):
                raise ValueError("target_ip must be an IPv4 address or DNS host name")
        else:
            if parsed.version != 4:
                raise ValueError("IPv6 target addresses are not supported")
    integer_limits = {
        "target_port": (1, 65535), "node_id": (0, 255), "tdm_total": (1, 255),
        "tdm_slot": (0, 254), "edge_tier": (0, 2), "pres_thresh": (0, 65535),
        "fall_thresh": (0, 65535), "vital_win": (32, 256),
        "vital_int": (100, 65535), "subk_count": (1, 32),
        "hop_dwell": (10, 0xFFFFFFFF), "swarm_hb": (1, 65535),
        "swarm_ingest": (1, 65535),
    }
    for key, (low, high) in integer_limits.items():
        if key in attrs and attrs[key] is not None:
            value = attrs[key]
            if not isinstance(value, int) or not low <= value <= high:
                raise ValueError(f"{key} must be an integer from {low} to {high}")
    if "tdm_slot" in attrs and "tdm_total" in attrs and attrs["tdm_slot"] >= attrs["tdm_total"]:
        raise ValueError("tdm_slot must be smaller than tdm_total")
    if "filter_mac" in attrs and attrs["filter_mac"]:
        parts = attrs["filter_mac"].split(":")
        if len(parts) != 6 or any(len(part) != 2 for part in parts):
            raise ValueError("filter_mac must use AA:BB:CC:DD:EE:FF format")
        try:
            if any(not 0 <= int(part, 16) <= 255 for part in parts):
                raise ValueError
        except ValueError as exc:
            raise ValueError("filter_mac contains an invalid hexadecimal byte") from exc
    for key in ("channel",):
        if key in attrs and attrs[key] is not None:
            channel = attrs[key]
            if not ((1 <= channel <= 14) or (36 <= channel <= 177)):
                raise ValueError("channel must be 1-14 or 36-177")
    if "hop_channels" in attrs and attrs["hop_channels"]:
        channels = [int(item.strip()) for item in attrs["hop_channels"].split(",")]
        if not 1 <= len(channels) <= 6:
            raise ValueError("hop_channels must contain 1 to 6 channels")
        for channel in channels:
            if not ((1 <= channel <= 14) or (36 <= channel <= 177)):
                raise ValueError(f"invalid hop channel: {channel}")


def _add_config_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", help="JSON file with configuration values")
    parser.add_argument("--ssid")
    parser.add_argument("--password")
    parser.add_argument("--target-ip", dest="target_ip",
                        help="Aggregator IPv4 address or DNS host name")
    parser.add_argument("--target-port", dest="target_port", type=int)
    parser.add_argument("--node-id", dest="node_id", type=int)
    parser.add_argument("--tdm-slot", dest="tdm_slot", type=int)
    parser.add_argument("--tdm-total", dest="tdm_total", type=int)
    parser.add_argument("--edge-tier", dest="edge_tier", type=int)
    parser.add_argument("--pres-thresh", dest="pres_thresh", type=int)
    parser.add_argument("--fall-thresh", dest="fall_thresh", type=int)
    parser.add_argument("--vital-win", dest="vital_win", type=int)
    parser.add_argument("--vital-int", dest="vital_int", type=int)
    parser.add_argument("--subk-count", dest="subk_count", type=int)
    parser.add_argument("--channel", type=int)
    parser.add_argument("--filter-mac", dest="filter_mac")
    parser.add_argument("--hop-channels", dest="hop_channels")
    parser.add_argument("--hop-dwell", dest="hop_dwell", type=int)
    parser.add_argument("--seed-url", dest="seed_url")
    parser.add_argument("--seed-token", dest="seed_token")
    parser.add_argument("--zone")
    parser.add_argument("--swarm-hb", dest="swarm_hb", type=int)
    parser.add_argument("--swarm-ingest", dest="swarm_ingest", type=int)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Read and configure a RuView ESP32 CSI node")
    subparsers = parser.add_subparsers(dest="command", required=True)

    info = subparsers.add_parser("info", help="read hardware, firmware, and NVS information")
    info.add_argument("--port", required=True)
    info.add_argument("--chip", default="esp32s3")
    info.add_argument("--baud", type=int, default=460800)
    info.add_argument("--show-secrets", action="store_true")

    write = subparsers.add_parser("write", help="merge and write NVS configuration")
    write.add_argument("--port", required=True)
    write.add_argument("--chip", default="esp32s3")
    write.add_argument("--baud", type=int, default=460800)
    write.add_argument("--yes", action="store_true", help="skip the write confirmation")
    write.add_argument("--allow-partial", action="store_true",
                       help="allow writing without a complete WiFi trio")
    _add_config_arguments(write)
    return parser


def _write_nvs(port: str, chip: str, baud: int, nvs_bin: bytes) -> None:
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as temp_file:
        temp_file.write(nvs_bin)
        temp_path = temp_file.name
    try:
        _run_esptool([
            "--chip", chip, "--port", port, "--baud", str(baud),
            "write-flash", hex(NVS_PARTITION_OFFSET), temp_path,
        ])
    finally:
        Path(temp_path).unlink(missing_ok=True)


def _config_values_equal(key: str, expected: Any, actual: Any) -> bool:
    if key == "filter_mac":
        return str(expected).lower() == str(actual).lower()
    if key == "hop_channels":
        def split_channels(value: Any) -> list[int]:
            return [int(item.strip()) for item in str(value).split(",")]
        return split_channels(expected) == split_channels(actual)
    return expected == actual


def _handle_info(args: argparse.Namespace) -> None:
    hardware = _read_hardware_info(args.port, args.chip, args.baud)
    config = read_nvs_from_device(args.port, args.chip, args.baud)
    result = copy.deepcopy(hardware)
    result["nvs"] = _display_config(config, args.show_secrets)
    print(json.dumps(result, indent=2, ensure_ascii=True, sort_keys=True))


def _handle_write(args: argparse.Namespace) -> None:
    current_nvs = read_nvs_from_device(args.port, args.chip, args.baud)
    current_attrs = _nvs_to_provision_attrs(current_nvs)
    updates = _load_updates(args)
    final_attrs = dict(current_attrs)
    final_attrs.update(updates)
    _validate_attrs(final_attrs)

    wifi_keys = {"ssid", "password", "target_ip"}
    if not args.allow_partial and updates.keys() & wifi_keys:
        missing = sorted(key for key in wifi_keys if not final_attrs.get(key))
        if missing:
            raise ValueError(
                "WiFi configuration is incomplete: " + ", ".join(missing) +
                ". Provide the full WiFi trio or use --allow-partial."
            )
    if not updates:
        raise ValueError("no configuration values were provided")

    provision_args = _empty_provision_args()
    for key, value in final_attrs.items():
        setattr(provision_args, key, value)
    nvs_bin = provision.generate_nvs_binary(
        provision.build_nvs_csv(provision_args), NVS_PARTITION_SIZE
    )

    summary = _display_config(final_attrs, show_secrets=False)
    print(json.dumps({"will_write": summary}, indent=2, ensure_ascii=True, sort_keys=True))
    if not args.yes:
        answer = input("Type WRITE to confirm writing NVS to the device: ")
        if answer.strip() != "WRITE":
            print("Cancelled.")
            return

    _write_nvs(args.port, args.chip, args.baud, nvs_bin)
    readback = read_nvs_from_device(args.port, args.chip, args.baud)
    actual_attrs = _nvs_to_provision_attrs(readback)
    mismatches: list[str] = []
    for key, expected in final_attrs.items():
        if key not in actual_attrs or not _config_values_equal(key, expected, actual_attrs[key]):
            mismatches.append(key)
    if mismatches:
        raise RuntimeError("NVS readback mismatch for: " + ", ".join(sorted(mismatches)))
    print("NVS write and readback verification succeeded.")


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "info":
            _handle_info(args)
        else:
            _handle_write(args)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
