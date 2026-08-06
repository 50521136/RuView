#!/usr/bin/env python3
"""Tkinter GUI for reading and writing a RuView ESP32 CSI node."""

from __future__ import annotations

import json
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable

import node_tool

try:
    from serial.tools import list_ports
except ImportError:  # pragma: no cover - handled by the runtime dependency check
    list_ports = None


INTEGER_FIELDS = {
    "target_port", "node_id", "tdm_slot", "tdm_total", "edge_tier",
    "pres_thresh", "fall_thresh", "vital_win", "vital_int", "subk_count",
    "hop_dwell", "swarm_hb", "swarm_ingest",
}

FIELD_GROUPS = [
    (
        "WiFi and server",
        [
            ("ssid", "WiFi SSID"),
            ("password", "WiFi password"),
            ("target_ip", "Server IP or domain"),
            ("target_port", "Server UDP port"),
        ],
    ),
    (
        "Node identity and mesh",
        [
            ("node_id", "Node ID"),
            ("tdm_slot", "TDM slot"),
            ("tdm_total", "TDM node count"),
            ("zone", "Zone"),
        ],
    ),
    (
        "CSI and edge processing",
        [
            ("edge_tier", "Edge tier"),
            ("channel", "CSI channel"),
            ("hop_channels", "Hop channels"),
            ("hop_dwell", "Hop dwell (ms)"),
            ("filter_mac", "Filter MAC"),
            ("pres_thresh", "Presence threshold"),
            ("fall_thresh", "Fall threshold"),
            ("vital_win", "Vital window"),
            ("vital_int", "Vital interval (ms)"),
            ("subk_count", "Top-K subcarriers"),
        ],
    ),
    (
        "Optional swarm server",
        [
            ("seed_url", "Seed URL"),
            ("seed_token", "Seed token"),
            ("swarm_hb", "Heartbeat (s)"),
            ("swarm_ingest", "Ingest interval (s)"),
        ],
    ),
]


class NodeToolApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("RuView ESP32 CSI Node")
        self.geometry("1120x760")
        self.minsize(900, 620)

        self.port_var = tk.StringVar(value="COM9")
        self.chip_var = tk.StringVar(value="esp32s3")
        self.baud_var = tk.StringVar(value="460800")
        self.status_var = tk.StringVar(value="Ready")
        self.password_status_var = tk.StringVar(value="Not read")
        self.clear_password_var = tk.BooleanVar(value=False)
        self.allow_partial_var = tk.BooleanVar(value=False)
        self.field_vars = {
            key: tk.StringVar() for group, fields in FIELD_GROUPS for key, label in fields
        }
        self.buttons: list[ttk.Button] = []
        self.current_nvs: dict[str, Any] = {}
        self._build_ui()
        self.refresh_ports()

    def _build_ui(self) -> None:
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)

        header = ttk.Frame(self, padding=(12, 10, 12, 6))
        header.grid(row=0, column=0, sticky="ew")
        header.columnconfigure(1, weight=1)
        ttk.Label(header, text="RuView ESP32 CSI Node", font=("Segoe UI", 15, "bold")).grid(
            row=0, column=0, sticky="w"
        )
        ttk.Label(header, textvariable=self.status_var).grid(row=0, column=1, sticky="e")

        content = ttk.Panedwindow(self, orient="horizontal")
        content.grid(row=1, column=0, sticky="nsew", padx=12, pady=(0, 8))

        left = ttk.Frame(content, padding=(0, 0, 10, 0))
        right = ttk.Frame(content, padding=(10, 0, 0, 0))
        content.add(left, weight=3)
        content.add(right, weight=2)
        left.columnconfigure(0, weight=1)
        left.rowconfigure(1, weight=1)
        right.columnconfigure(0, weight=1)
        right.rowconfigure(0, weight=1)

        connection = ttk.LabelFrame(left, text="Connection", padding=8)
        connection.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        connection.columnconfigure(1, weight=1)
        ttk.Label(connection, text="Serial port").grid(row=0, column=0, sticky="w", padx=(0, 8))
        self.port_combo = ttk.Combobox(connection, textvariable=self.port_var, width=16)
        self.port_combo.grid(row=0, column=1, sticky="ew")
        self._add_button(connection, "Refresh", self.refresh_ports, row=0, column=2, padx=(6, 0))
        ttk.Label(connection, text="Chip").grid(row=1, column=0, sticky="w", padx=(0, 8), pady=(6, 0))
        ttk.Entry(connection, textvariable=self.chip_var, width=16).grid(row=1, column=1, sticky="w", pady=(6, 0))
        ttk.Label(connection, text="Baud").grid(row=1, column=2, sticky="e", padx=(8, 4), pady=(6, 0))
        ttk.Entry(connection, textvariable=self.baud_var, width=10).grid(row=1, column=3, sticky="w", pady=(6, 0))

        actions = ttk.Frame(left)
        actions.grid(row=1, column=0, sticky="nsew")
        actions.columnconfigure(0, weight=1)
        actions.rowconfigure(0, weight=1)
        form_canvas = tk.Canvas(actions, highlightthickness=0)
        form_scroll = ttk.Scrollbar(actions, orient="vertical", command=form_canvas.yview)
        form_canvas.configure(yscrollcommand=form_scroll.set)
        form_canvas.grid(row=0, column=0, sticky="nsew")
        form_scroll.grid(row=0, column=1, sticky="ns")
        form = ttk.Frame(form_canvas, padding=(0, 0, 8, 0))
        form_window = form_canvas.create_window((0, 0), window=form, anchor="nw")
        form.columnconfigure(1, weight=1)

        def update_scroll_region(_event: tk.Event) -> None:
            form_canvas.configure(scrollregion=form_canvas.bbox("all"))

        def resize_form(event: tk.Event) -> None:
            form_canvas.itemconfigure(form_window, width=event.width)

        form.bind("<Configure>", update_scroll_region)
        form_canvas.bind("<Configure>", resize_form)

        row = 0
        for title, fields in FIELD_GROUPS:
            frame = ttk.LabelFrame(form, text=title, padding=8)
            frame.grid(row=row, column=0, sticky="ew", pady=(0, 8))
            frame.columnconfigure(1, weight=1)
            for field_row, (key, label) in enumerate(fields):
                ttk.Label(frame, text=label).grid(row=field_row, column=0, sticky="w", padx=(0, 8), pady=2)
                entry = ttk.Entry(frame, textvariable=self.field_vars[key])
                if key in {"password", "seed_token"}:
                    entry.configure(show="*")
                entry.grid(row=field_row, column=1, sticky="ew", pady=2)
            if title == "WiFi and server":
                controls = ttk.Frame(frame)
                controls.grid(row=len(fields), column=1, sticky="w", pady=(4, 0))
                ttk.Checkbutton(
                    controls, text="Clear password", variable=self.clear_password_var
                ).pack(side="left")
                ttk.Label(controls, textvariable=self.password_status_var).pack(side="left", padx=(10, 0))
            row += 1

        options = ttk.Frame(form)
        options.grid(row=row, column=0, sticky="ew", pady=(0, 8))
        ttk.Checkbutton(
            options, text="Allow incomplete WiFi configuration", variable=self.allow_partial_var
        ).pack(side="left")

        action_bar = ttk.Frame(form)
        action_bar.grid(row=row + 1, column=0, sticky="ew")
        self._add_button(action_bar, "Read device", self.read_device, row=0, column=0, padx=(0, 6))
        self._add_button(action_bar, "Write configuration", self.write_device, row=0, column=1, padx=(0, 6))
        self._add_button(action_bar, "Import JSON", self.import_json, row=0, column=2, padx=(0, 6))

        info_frame = ttk.LabelFrame(right, text="Device information", padding=8)
        info_frame.grid(row=0, column=0, sticky="nsew")
        info_frame.columnconfigure(0, weight=1)
        info_frame.rowconfigure(0, weight=1)
        self.info_text = tk.Text(info_frame, width=45, wrap="none", state="disabled")
        info_scroll_y = ttk.Scrollbar(info_frame, orient="vertical", command=self.info_text.yview)
        info_scroll_x = ttk.Scrollbar(info_frame, orient="horizontal", command=self.info_text.xview)
        self.info_text.configure(yscrollcommand=info_scroll_y.set, xscrollcommand=info_scroll_x.set)
        self.info_text.grid(row=0, column=0, sticky="nsew")
        info_scroll_y.grid(row=0, column=1, sticky="ns")
        info_scroll_x.grid(row=1, column=0, sticky="ew")

        footer = ttk.Label(self, text="Passwords and tokens are masked when reading from the device.", padding=(12, 0, 12, 8))
        footer.grid(row=2, column=0, sticky="w")

    def _add_button(self, parent: ttk.Widget, text: str, command: Callable[[], None], *, row: int, column: int, padx: tuple[int, int] = (0, 0)) -> None:
        button = ttk.Button(parent, text=text, command=command)
        button.grid(row=row, column=column, sticky="w", padx=padx)
        self.buttons.append(button)

    def refresh_ports(self) -> None:
        ports: list[str] = []
        if list_ports is not None:
            ports = [port.device for port in list_ports.comports()]
        if self.port_var.get() and self.port_var.get() not in ports:
            ports.insert(0, self.port_var.get())
        self.port_combo["values"] = ports
        self.status_var.set(f"Ports: {', '.join(ports) if ports else 'none detected'}")

    def _connection(self) -> tuple[str, str, int]:
        port = self.port_var.get().strip()
        chip = self.chip_var.get().strip() or "esp32s3"
        if not port:
            raise ValueError("Select a serial port first")
        try:
            baud = int(self.baud_var.get().strip())
        except ValueError as exc:
            raise ValueError("Baud must be an integer") from exc
        return port, chip, baud

    def _set_info(self, value: Any) -> None:
        rendered = value if isinstance(value, str) else json.dumps(value, indent=2, ensure_ascii=True, sort_keys=True)
        self.info_text.configure(state="normal")
        self.info_text.delete("1.0", "end")
        self.info_text.insert("1.0", rendered)
        self.info_text.configure(state="disabled")

    def _set_busy(self, busy: bool, message: str) -> None:
        for button in self.buttons:
            button.configure(state="disabled" if busy else "normal")
        self.status_var.set(message)

    def _run_async(self, label: str, work: Callable[[], Any], on_success: Callable[[Any], None]) -> None:
        self._set_busy(True, label)

        def worker() -> None:
            try:
                result = work()
            except Exception as exc:  # surfaced on the UI thread
                self.after(0, lambda exc=exc: self._operation_failed(exc))
            else:
                self.after(0, lambda result=result: self._operation_succeeded(on_success, result))

        threading.Thread(target=worker, daemon=True).start()

    def _operation_succeeded(self, callback: Callable[[Any], None], result: Any) -> None:
        self._set_busy(False, "Ready")
        callback(result)

    def _operation_failed(self, exc: Exception) -> None:
        self._set_busy(False, "Error")
        messagebox.showerror("Operation failed", str(exc))

    def read_device(self) -> None:
        try:
            port, chip, baud = self._connection()
        except ValueError as exc:
            messagebox.showerror("Invalid connection", str(exc))
            return

        def work() -> tuple[dict[str, Any], dict[str, Any]]:
            hardware = node_tool._read_hardware_info(port, chip, baud)
            config = node_tool.read_nvs_from_device(port, chip, baud)
            return hardware, config

        self._run_async("Reading device...", work, self._read_completed)

    def _read_completed(self, result: tuple[dict[str, Any], dict[str, Any]]) -> None:
        hardware, config = result
        self.current_nvs = config
        attrs = node_tool._nvs_to_provision_attrs(config)
        self._fill_fields(attrs)
        self.password_status_var.set("Set on device" if config.get("password") else "Empty on device")
        display = dict(hardware)
        display["nvs"] = node_tool._display_config(config, show_secrets=False)
        self._set_info(display)
        self.status_var.set("Read completed")

    def _fill_fields(self, attrs: dict[str, Any]) -> None:
        for key, value in attrs.items():
            if key in self.field_vars:
                self.field_vars[key].set(str(value))
        self.field_vars["password"].set("")
        self.field_vars["seed_token"].set("")
        self.clear_password_var.set(False)

    def _collect_updates(self) -> dict[str, Any]:
        updates: dict[str, Any] = {}
        for key, variable in self.field_vars.items():
            value = variable.get() if key in {"password", "seed_token"} else variable.get().strip()
            if value:
                updates[key] = int(value) if key in INTEGER_FIELDS else value
        if self.clear_password_var.get():
            updates["password"] = ""
        return updates

    def write_device(self) -> None:
        try:
            port, chip, baud = self._connection()
            updates = self._collect_updates()
        except (ValueError, TypeError) as exc:
            messagebox.showerror("Invalid configuration", str(exc))
            return
        if not updates:
            messagebox.showerror("Invalid configuration", "Enter at least one value to write")
            return
        if not messagebox.askyesno(
            "Confirm write",
            "The tool will read the current NVS, merge these fields, write the NVS partition, and verify it. Continue?",
        ):
            return
        allow_partial = self.allow_partial_var.get()

        def work() -> tuple[dict[str, Any], dict[str, Any]]:
            current_nvs = node_tool.read_nvs_from_device(port, chip, baud)
            final_attrs = node_tool._nvs_to_provision_attrs(current_nvs)
            final_attrs.update(updates)
            node_tool._validate_attrs(final_attrs)
            if not allow_partial and updates.keys() & {"ssid", "password", "target_ip"}:
                missing = sorted(key for key in ("ssid", "password", "target_ip") if not final_attrs.get(key))
                if missing:
                    raise ValueError("WiFi configuration is incomplete: " + ", ".join(missing))
            provision_args = node_tool._empty_provision_args()
            for key, value in final_attrs.items():
                setattr(provision_args, key, value)
            nvs_bin = node_tool.provision.generate_nvs_binary(
                node_tool.provision.build_nvs_csv(provision_args), node_tool.NVS_PARTITION_SIZE
            )
            node_tool._write_nvs(port, chip, baud, nvs_bin)
            readback = node_tool.read_nvs_from_device(port, chip, baud)
            actual_attrs = node_tool._nvs_to_provision_attrs(readback)
            mismatches = [
                key for key, expected in final_attrs.items()
                if key not in actual_attrs or not node_tool._config_values_equal(key, expected, actual_attrs[key])
            ]
            if mismatches:
                raise RuntimeError("NVS readback mismatch for: " + ", ".join(sorted(mismatches)))
            return final_attrs, readback

        self._run_async("Writing and verifying...", work, self._write_completed)

    def _write_completed(self, result: tuple[dict[str, Any], dict[str, Any]]) -> None:
        attrs, config = result
        self.current_nvs = config
        self._fill_fields(attrs)
        self.password_status_var.set("Set on device" if config.get("password") else "Empty on device")
        self._set_info({"nvs": node_tool._display_config(config, show_secrets=False)})
        self.status_var.set("Write and readback verification completed")
        messagebox.showinfo("Write completed", "Configuration was written and verified successfully.")

    def import_json(self) -> None:
        path = filedialog.askopenfilename(
            title="Import configuration JSON",
            filetypes=[("JSON files", "*.json"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("JSON root must be an object")
            for key, value in data.items():
                normal_key, normal_value = node_tool._normalise_update(key, value)
                if normal_key in self.field_vars and normal_value is not None:
                    if isinstance(normal_value, list):
                        normal_value = ",".join(str(item) for item in normal_value)
                    self.field_vars[normal_key].set(str(normal_value))
            self.status_var.set(f"Loaded {Path(path).name}")
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            messagebox.showerror("Import failed", str(exc))


if __name__ == "__main__":
    NodeToolApp().mainloop()
