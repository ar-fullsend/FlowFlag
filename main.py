#!/usr/bin/env python3
"""
FlowFlag - Real-time TCP/UDP Conversation Analyzer with Country Flags
for Windows

Requirements:
- Npcap installed
- Run as Administrator
- GeoLite2-Country.mmdb in same folder (or update path)
"""

import customtkinter as ctk
import tkinter as tk
from tkinter import ttk, messagebox
import threading
import time
import queue
import os
import psutil
from datetime import datetime

from scapy.all import sniff, IP, TCP, UDP, conf

import geoip2.database

# ================== CONFIG ==================
GEO_DB_PATH = "GeoLite2-Country.mmdb"  # Place the .mmdb file here
UPDATE_INTERVAL_MS = 900

# Simple private IP check
def is_private_ip(ip):
    if ip.startswith(("10.", "192.168.", "127.")):
        return True
    if ip.startswith("172."):
        try:
            second = int(ip.split(".")[1])
            if 16 <= second <= 31:
                return True
        except:
            pass
    return False

# Emoji flag from 2-letter country code
def country_code_to_flag(cc):
    if not cc or cc.upper() in ("XX", ""):
        return "🏳️"
    try:
        return "".join(chr(ord(c) + 127397) for c in cc.upper())
    except:
        return "🏳️"

class FlowFlagApp:
    def __init__(self):
        self.root = ctk.CTk()
        self.root.title("FlowFlag - Real-time Network Conversations")
        self.root.geometry("1100x680")
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.geo_reader = None
        self.load_geo_database()

        self.flows = {}          # key -> dict with stats
        self.endpoints = {}      # ip -> {'country': , 'flag': , 'bytes': , 'packets': }
        self.lock = threading.Lock()
        self.stop_sniff = threading.Event()
        self.update_queue = queue.Queue()
        self.sniff_thread = None
        self.selected_interface = None

        self.create_ui()
        self.root.after(UPDATE_INTERVAL_MS, self.periodic_update)

    def load_geo_database(self):
        if os.path.exists(GEO_DB_PATH):
            try:
                self.geo_reader = geoip2.database.Reader(GEO_DB_PATH)
                print("[INFO] GeoIP database loaded successfully")
            except Exception as e:
                print(f"[WARN] Could not load GeoIP DB: {e}")
                self.geo_reader = None
        else:
            print("[INFO] No GeoLite2-Country.mmdb found. Countries will show as Unknown.")

    def get_country_info(self, ip):
        if is_private_ip(ip):
            return "Private", "🏠"
        if not self.geo_reader:
            return "Unknown", "❓"
        try:
            response = self.geo_reader.country(ip)
            country = response.country.name or "Unknown"
            cc = response.country.iso_code or "XX"
            flag = country_code_to_flag(cc)
            return country, flag
        except:
            return "Unknown", "❓"

    def create_ui(self):
        # Top control bar
        top = ctk.CTkFrame(self.root, height=70)
        top.pack(fill="x", padx=10, pady=8)

        ctk.CTkLabel(top, text="FlowFlag", font=ctk.CTkFont(size=22, weight="bold")).pack(side="left", padx=10)

        # Interface selection
        ctk.CTkLabel(top, text="Interface:").pack(side="left", padx=(20, 5))
        self.interface_var = ctk.StringVar()
        self.interface_combo = ctk.CTkComboBox(top, variable=self.interface_var, width=220, values=self.get_interfaces())
        self.interface_combo.pack(side="left")

        # Filter
        ctk.CTkLabel(top, text="BPF Filter:").pack(side="left", padx=(15, 5))
        self.filter_entry = ctk.CTkEntry(top, width=200, placeholder_text="tcp or udp")
        self.filter_entry.pack(side="left")

        # Buttons
        self.start_btn = ctk.CTkButton(top, text="▶ Start Capture", width=140, command=self.start_capture)
        self.start_btn.pack(side="left", padx=10)

        self.stop_btn = ctk.CTkButton(top, text="⏹ Stop", width=100, fg_color="#aa3333", command=self.stop_capture, state="disabled")
        self.stop_btn.pack(side="left")

        ctk.CTkButton(top, text="Clear", width=80, command=self.clear_data).pack(side="left", padx=8)

        # Main content - Notebook style with two views
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=10, pady=5)

        # Tab 1: Active Conversations
        self.tab_flows = ctk.CTkFrame(self.notebook)
        self.notebook.add(self.tab_flows, text="Active Conversations")
        self.create_flows_table(self.tab_flows)

        # Tab 2: Endpoints
        self.tab_endpoints = ctk.CTkFrame(self.notebook)
        self.notebook.add(self.tab_endpoints, text="Unique Endpoints")
        self.create_endpoints_table(self.tab_endpoints)

        # Status bar
        self.status_label = ctk.CTkLabel(self.root, text="Ready. Run as Administrator + Npcap required.", anchor="w")
        self.status_label.pack(fill="x", padx=10, pady=4)

    def get_interfaces(self):
        interfaces = []
        try:
            for iface, addrs in psutil.net_if_addrs().items():
                # Prefer interfaces with IPv4
                has_ipv4 = any(a.family == 2 for a in addrs)  # AF_INET
                if has_ipv4:
                    interfaces.append(iface)
        except:
            interfaces = ["eth0", "Wi-Fi", "Ethernet"]
        return interfaces or ["Any"]

    def create_flows_table(self, parent):
        columns = ("time", "proto", "src", "sport", "dst", "dport", "packets", "bytes", "last_seen")
        self.tree_flows = ttk.Treeview(parent, columns=columns, show="headings", height=18)

        self.tree_flows.heading("time", text="First Seen")
        self.tree_flows.heading("proto", text="Proto")
        self.tree_flows.heading("src", text="Source IP")
        self.tree_flows.heading("sport", text="SPort")
        self.tree_flows.heading("dst", text="Destination IP")
        self.tree_flows.heading("dport", text="DPort")
        self.tree_flows.heading("packets", text="Packets")
        self.tree_flows.heading("bytes", text="Bytes")
        self.tree_flows.heading("last_seen", text="Last Seen")

        self.tree_flows.column("time", width=140)
        self.tree_flows.column("proto", width=60, anchor="center")
        self.tree_flows.column("src", width=160)
        self.tree_flows.column("sport", width=70, anchor="center")
        self.tree_flows.column("dst", width=160)
        self.tree_flows.column("dport", width=70, anchor="center")
        self.tree_flows.column("packets", width=70, anchor="center")
        self.tree_flows.column("bytes", width=90, anchor="center")
        self.tree_flows.column("last_seen", width=140)

        vsb = ttk.Scrollbar(parent, orient="vertical", command=self.tree_flows.yview)
        self.tree_flows.configure(yscrollcommand=vsb.set)
        self.tree_flows.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

    def create_endpoints_table(self, parent):
        columns = ("ip", "flag", "country", "packets", "bytes", "connections")
        self.tree_endpoints = ttk.Treeview(parent, columns=columns, show="headings", height=18)

        self.tree_endpoints.heading("ip", text="IP Address")
        self.tree_endpoints.heading("flag", text="Flag")
        self.tree_endpoints.heading("country", text="Country / Location")
        self.tree_endpoints.heading("packets", text="Packets")
        self.tree_endpoints.heading("bytes", text="Total Bytes")
        self.tree_endpoints.heading("connections", text="Active Flows")

        self.tree_endpoints.column("ip", width=180)
        self.tree_endpoints.column("flag", width=50, anchor="center")
        self.tree_endpoints.column("country", width=200)
        self.tree_endpoints.column("packets", width=90, anchor="center")
        self.tree_endpoints.column("bytes", width=110, anchor="center")
        self.tree_endpoints.column("connections", width=110, anchor="center")

        vsb2 = ttk.Scrollbar(parent, orient="vertical", command=self.tree_endpoints.yview)
        self.tree_endpoints.configure(yscrollcommand=vsb2.set)
        self.tree_endpoints.pack(side="left", fill="both", expand=True)
        vsb2.pack(side="right", fill="y")

    def make_flow_key(self, src_ip, src_port, dst_ip, dst_port, proto):
        # Bidirectional key
        if (src_ip, src_port) > (dst_ip, dst_port):
            src_ip, src_port, dst_ip, dst_port = dst_ip, dst_port, src_ip, src_port
        return f"{proto}:{src_ip}:{src_port}-{dst_ip}:{dst_port}"

    def packet_handler(self, pkt):
        if IP not in pkt:
            return

        ip_layer = pkt[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst

        if TCP in pkt:
            proto = "TCP"
            sport = pkt[TCP].sport
            dport = pkt[TCP].dport
        elif UDP in pkt:
            proto = "UDP"
            sport = pkt[UDP].sport
            dport = pkt[UDP].dport
        else:
            return

        key = self.make_flow_key(src_ip, sport, dst_ip, dport, proto)
        now = datetime.now().strftime("%H:%M:%S")
        length = len(pkt)

        with self.lock:
            if key not in self.flows:
                self.flows[key] = {
                    "first_seen": now,
                    "proto": proto,
                    "src": src_ip,
                    "sport": sport,
                    "dst": dst_ip,
                    "dport": dport,
                    "packets": 0,
                    "bytes": 0,
                    "last_seen": now
                }
            self.flows[key]["packets"] += 1
            self.flows[key]["bytes"] += length
            self.flows[key]["last_seen"] = now

            # Update endpoints
            for ip in (src_ip, dst_ip):
                if ip not in self.endpoints:
                    country, flag = self.get_country_info(ip)
                    self.endpoints[ip] = {
                        "country": country,
                        "flag": flag,
                        "packets": 0,
                        "bytes": 0,
                        "flows": set()
                    }
                self.endpoints[ip]["packets"] += 1
                self.endpoints[ip]["bytes"] += length
                self.endpoints[ip]["flows"].add(key)

        # Signal UI update (non-blocking)
        try:
            self.update_queue.put_nowait(True)
        except:
            pass

    def start_capture(self):
        iface = self.interface_var.get()
        if not iface or iface == "Any":
            iface = None  # Scapy will use default

        bpf_filter = self.filter_entry.get().strip() or "tcp or udp"

        self.stop_sniff.clear()
        self.start_btn.configure(state="disabled")
        self.stop_btn.configure(state="normal")
        self.status_label.configure(text=f"Capturing on {iface or 'default interface'} | Filter: {bpf_filter}")

        def sniff_loop():
            try:
                sniff(
                    iface=iface,
                    filter=bpf_filter,
                    prn=self.packet_handler,
                    stop_filter=lambda x: self.stop_sniff.is_set(),
                    store=False
                )
            except Exception as e:
                print(f"[SNiff ERROR] {e}")
                self.root.after(0, lambda: messagebox.showerror("Capture Error", str(e)))

        self.sniff_thread = threading.Thread(target=sniff_loop, daemon=True)
        self.sniff_thread.start()

    def stop_capture(self):
        self.stop_sniff.set()
        self.start_btn.configure(state="normal")
        self.stop_btn.configure(state="disabled")
        self.status_label.configure(text="Capture stopped.")

    def clear_data(self):
        with self.lock:
            self.flows.clear()
            self.endpoints.clear()
        self.refresh_tables()

    def periodic_update(self):
        # Drain queue
        updated = False
        while not self.update_queue.empty():
            try:
                self.update_queue.get_nowait()
                updated = True
            except:
                break

        if updated:
            self.refresh_tables()

        self.root.after(UPDATE_INTERVAL_MS, self.periodic_update)

    def refresh_tables(self):
        with self.lock:
            flows_snapshot = list(self.flows.values())
            endpoints_snapshot = list(self.endpoints.items())

        # === Update Flows Table ===
        for item in self.tree_flows.get_children():
            self.tree_flows.delete(item)

        for flow in sorted(flows_snapshot, key=lambda x: x["last_seen"], reverse=True)[:150]:  # limit rows
            self.tree_flows.insert("", "end", values=(
                flow["first_seen"],
                flow["proto"],
                flow["src"],
                flow["sport"],
                flow["dst"],
                flow["dport"],
                flow["packets"],
                flow["bytes"],
                flow["last_seen"]
            ))

        # === Update Endpoints Table ===
        for item in self.tree_endpoints.get_children():
            self.tree_endpoints.delete(item)

        for ip, data in sorted(endpoints_snapshot, key=lambda x: x[1]["bytes"], reverse=True)[:100]:
            self.tree_endpoints.insert("", "end", values=(
                ip,
                data["flag"],
                data["country"],
                data["packets"],
                data["bytes"],
                len(data["flows"])
            ))

    def run(self):
        self.root.mainloop()


if __name__ == "__main__":
    print("FlowFlag starting...")
    print("Make sure you run this as Administrator and have Npcap + GeoLite2 DB ready.")
    app = FlowFlagApp()
    app.run()
