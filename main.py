#!/usr/bin/env python3
"""FlowFlag - Real-time TCP/UDP Conversation Analyzer with Country Flags.

A desktop GUI that shows live network conversations and the country each remote
IP belongs to. Works on Windows (Npcap), Linux and macOS (libpcap).

Requirements:
- A packet-capture backend: Npcap on Windows, libpcap on Linux/macOS.
- Run with sufficient privileges (Administrator / root / sudo).
- A GeoLite2-Country.mmdb file for country lookups (optional; without it
  countries show as "Unknown").

Run ``python main.py --help`` for command line options.
"""

from __future__ import annotations

import argparse
import logging
import queue
import threading
from datetime import datetime

import customtkinter as ctk
from tkinter import ttk, messagebox

import psutil
from scapy.all import sniff, IP, TCP, UDP

from flowflag import __version__
from flowflag.core import FlowTracker
from flowflag.geo import GeoResolver

log = logging.getLogger("flowflag")

# ================== CONFIG ==================
DEFAULT_GEO_DB_PATH = "GeoLite2-Country.mmdb"
DEFAULT_FILTER = "tcp or udp"
UPDATE_INTERVAL_MS = 900
MAX_FLOW_ROWS = 150
MAX_ENDPOINT_ROWS = 100


def _fmt_time(epoch: float) -> str:
    return datetime.fromtimestamp(epoch).strftime("%H:%M:%S")


def _fmt_bytes(num: int) -> str:
    """Human-readable byte count (1.2 KB, 3.4 MB, ...)."""
    value = float(num)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TB"


class FlowFlagApp:
    def __init__(self, geo_db_path: str = DEFAULT_GEO_DB_PATH,
                 default_filter: str = DEFAULT_FILTER,
                 default_interface: str = "") -> None:
        self.root = ctk.CTk()
        self.root.title("FlowFlag - Real-time Network Conversations")
        self.root.geometry("1100x680")
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.geo = GeoResolver(geo_db_path)
        self.tracker = FlowTracker(geo_lookup=self.geo.lookup)

        self.default_filter = default_filter
        self.default_interface = default_interface

        self.stop_sniff = threading.Event()
        self.update_queue: "queue.Queue[bool]" = queue.Queue()
        self.sniff_thread: threading.Thread | None = None

        self.create_ui()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.after(UPDATE_INTERVAL_MS, self.periodic_update)

    # ------------------------------------------------------------------ UI ---
    def create_ui(self) -> None:
        top = ctk.CTkFrame(self.root, height=70)
        top.pack(fill="x", padx=10, pady=8)

        ctk.CTkLabel(top, text="FlowFlag",
                     font=ctk.CTkFont(size=22, weight="bold")).pack(side="left", padx=10)

        ctk.CTkLabel(top, text="Interface:").pack(side="left", padx=(20, 5))
        self.interface_var = ctk.StringVar(value=self.default_interface)
        self.interface_combo = ctk.CTkComboBox(
            top, variable=self.interface_var, width=220, values=self.get_interfaces())
        self.interface_combo.pack(side="left")

        ctk.CTkLabel(top, text="BPF Filter:").pack(side="left", padx=(15, 5))
        self.filter_entry = ctk.CTkEntry(top, width=200, placeholder_text=DEFAULT_FILTER)
        if self.default_filter:
            self.filter_entry.insert(0, self.default_filter)
        self.filter_entry.pack(side="left")

        self.start_btn = ctk.CTkButton(top, text="▶ Start Capture", width=140,
                                        command=self.start_capture)
        self.start_btn.pack(side="left", padx=10)

        self.stop_btn = ctk.CTkButton(top, text="⏹ Stop", width=100, fg_color="#aa3333",
                                      command=self.stop_capture, state="disabled")
        self.stop_btn.pack(side="left")

        ctk.CTkButton(top, text="Clear", width=80, command=self.clear_data).pack(
            side="left", padx=8)

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=10, pady=5)

        self.tab_flows = ctk.CTkFrame(self.notebook)
        self.notebook.add(self.tab_flows, text="Active Conversations")
        self.create_flows_table(self.tab_flows)

        self.tab_endpoints = ctk.CTkFrame(self.notebook)
        self.notebook.add(self.tab_endpoints, text="Unique Endpoints")
        self.create_endpoints_table(self.tab_endpoints)

        backend = "GeoIP active" if self.geo.available else "GeoIP unavailable (Unknown)"
        self.status_label = ctk.CTkLabel(
            self.root,
            text=f"Ready. Requires admin/root privileges + capture backend. {backend}.",
            anchor="w")
        self.status_label.pack(fill="x", padx=10, pady=4)

    def get_interfaces(self) -> list[str]:
        try:
            interfaces = [
                iface
                for iface, addrs in psutil.net_if_addrs().items()
                if any(a.family == 2 for a in addrs)  # AF_INET
            ]
        except Exception:
            interfaces = ["eth0", "Wi-Fi", "Ethernet"]
        return interfaces or ["Any"]

    def create_flows_table(self, parent) -> None:
        columns = ("time", "proto", "src", "sport", "dst", "dport",
                   "packets", "bytes", "last_seen")
        self.tree_flows = ttk.Treeview(parent, columns=columns, show="headings", height=18)
        headers = {
            "time": ("First Seen", 140, "w"), "proto": ("Proto", 60, "center"),
            "src": ("Source IP", 160, "w"), "sport": ("SPort", 70, "center"),
            "dst": ("Destination IP", 160, "w"), "dport": ("DPort", 70, "center"),
            "packets": ("Packets", 70, "center"), "bytes": ("Bytes", 90, "center"),
            "last_seen": ("Last Seen", 140, "w"),
        }
        for col, (text, width, anchor) in headers.items():
            self.tree_flows.heading(col, text=text)
            self.tree_flows.column(col, width=width, anchor=anchor)

        vsb = ttk.Scrollbar(parent, orient="vertical", command=self.tree_flows.yview)
        self.tree_flows.configure(yscrollcommand=vsb.set)
        self.tree_flows.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

    def create_endpoints_table(self, parent) -> None:
        columns = ("ip", "flag", "country", "packets", "bytes", "connections")
        self.tree_endpoints = ttk.Treeview(parent, columns=columns, show="headings", height=18)
        headers = {
            "ip": ("IP Address", 180, "w"), "flag": ("Flag", 50, "center"),
            "country": ("Country / Location", 200, "w"),
            "packets": ("Packets", 90, "center"), "bytes": ("Total Bytes", 110, "center"),
            "connections": ("Active Flows", 110, "center"),
        }
        for col, (text, width, anchor) in headers.items():
            self.tree_endpoints.heading(col, text=text)
            self.tree_endpoints.column(col, width=width, anchor=anchor)

        vsb = ttk.Scrollbar(parent, orient="vertical", command=self.tree_endpoints.yview)
        self.tree_endpoints.configure(yscrollcommand=vsb.set)
        self.tree_endpoints.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

    # ------------------------------------------------------------- capture ---
    def packet_handler(self, pkt) -> None:
        if IP not in pkt:
            return
        ip_layer = pkt[IP]

        if TCP in pkt:
            proto, l4 = "TCP", pkt[TCP]
        elif UDP in pkt:
            proto, l4 = "UDP", pkt[UDP]
        else:
            return

        self.tracker.record(
            ip_layer.src, l4.sport, ip_layer.dst, l4.dport, proto, len(pkt))

        try:
            self.update_queue.put_nowait(True)
        except queue.Full:
            pass

    def start_capture(self) -> None:
        iface = self.interface_var.get().strip()
        if not iface or iface == "Any":
            iface = None

        bpf_filter = self.filter_entry.get().strip() or DEFAULT_FILTER

        self.stop_sniff.clear()
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.status_label.configure(
            text=f"Capturing on {iface or 'default interface'} | Filter: {bpf_filter}")

        def sniff_loop() -> None:
            try:
                sniff(iface=iface, filter=bpf_filter, prn=self.packet_handler,
                      stop_filter=lambda _pkt: self.stop_sniff.is_set(), store=False)
            except Exception as exc:
                log.error("Capture error: %s", exc)
                self.root.after(0, lambda: messagebox.showerror("Capture Error", str(exc)))
                self.root.after(0, self._reset_buttons)

        self.sniff_thread = threading.Thread(target=sniff_loop, daemon=True)
        self.sniff_thread.start()

    def _reset_buttons(self) -> None:
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")

    def stop_capture(self) -> None:
        self.stop_sniff.set()
        self._reset_buttons()
        self.status_label.configure(text="Capture stopped.")

    def clear_data(self) -> None:
        self.tracker.clear()
        self.refresh_tables()

    # -------------------------------------------------------------- update ---
    def periodic_update(self) -> None:
        updated = False
        while not self.update_queue.empty():
            try:
                self.update_queue.get_nowait()
                updated = True
            except queue.Empty:
                break

        if updated:
            self.refresh_tables()

        self.root.after(UPDATE_INTERVAL_MS, self.periodic_update)

    def refresh_tables(self) -> None:
        flows = self.tracker.snapshot_flows()
        endpoints = self.tracker.snapshot_endpoints()

        self.tree_flows.delete(*self.tree_flows.get_children())
        for flow in sorted(flows, key=lambda f: f.last_seen, reverse=True)[:MAX_FLOW_ROWS]:
            self.tree_flows.insert("", "end", values=(
                _fmt_time(flow.first_seen), flow.proto, flow.src, flow.sport,
                flow.dst, flow.dport, flow.packets, _fmt_bytes(flow.bytes),
                _fmt_time(flow.last_seen)))

        self.tree_endpoints.delete(*self.tree_endpoints.get_children())
        for ip, data in sorted(
                endpoints, key=lambda kv: kv[1].bytes, reverse=True)[:MAX_ENDPOINT_ROWS]:
            self.tree_endpoints.insert("", "end", values=(
                ip, data.flag, data.country, data.packets,
                _fmt_bytes(data.bytes), len(data.flows)))

    def on_close(self) -> None:
        self.stop_sniff.set()
        self.geo.close()
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--geo-db", default=DEFAULT_GEO_DB_PATH,
                        help="Path to GeoLite2-Country.mmdb (default: %(default)s)")
    parser.add_argument("--filter", default=DEFAULT_FILTER,
                        help="Initial BPF capture filter (default: %(default)r)")
    parser.add_argument("--interface", default="",
                        help="Pre-select a capture interface by name")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    parser.add_argument("--version", action="version", version=f"FlowFlag {__version__}")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")

    log.info("FlowFlag %s starting...", __version__)
    log.info("Ensure you have a capture backend (Npcap/libpcap) and admin/root rights.")
    app = FlowFlagApp(geo_db_path=args.geo_db, default_filter=args.filter,
                      default_interface=args.interface)
    app.run()


if __name__ == "__main__":
    main()
