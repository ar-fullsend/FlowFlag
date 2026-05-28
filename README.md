# FlowFlag

**Real-time TCP/UDP conversation analyzer** with automatic country flags for
every IP address.

A lightweight desktop tool to monitor active network flows, see exactly who
you're talking to (by country), and analyze traffic in real time. Originally
Windows-focused, it now runs anywhere Scapy has a capture backend — **Windows
(Npcap), Linux and macOS (libpcap)**.

## Key Features

- Real-time packet capture using Scapy
- Live conversation tracking with direction-independent TCP & UDP flow keys
- Country flags + GeoIP for every IP (using MaxMind GeoLite2)
- Robust private/loopback/link-local/CGNAT detection (IPv4 **and** IPv6)
- Bounded memory: idle flows expire and collections are size-capped, so long
  captures don't grow unbounded
- Modern dark UI with CustomTkinter; active flows and unique endpoints tabs
- Human-readable byte counts and proper chronological sorting
- BPF filter support and command-line configuration
- Works offline (countries simply show as "Unknown" without the GeoIP DB)

## Requirements

- Python 3.9+
- A packet-capture backend:
  - **Windows:** [Npcap](https://npcap.com/)
  - **Linux/macOS:** libpcap (usually preinstalled; `sudo apt install libpcap-dev` if needed)
- Elevated privileges to capture packets (Administrator / `sudo`)
- *(Optional)* `GeoLite2-Country.mmdb` from [MaxMind](https://www.maxmind.com/) for country lookups

## Setup

```bash
pip install -r requirements.txt
# (optional) download GeoLite2-Country.mmdb and place it next to main.py
```

## Usage

```bash
# Windows: run from an Administrator terminal
# Linux/macOS:
sudo python main.py

# Options
python main.py --help
python main.py --geo-db /path/to/GeoLite2-Country.mmdb --filter "tcp port 443" --interface eth0
```

| Option        | Description                                          |
| ------------- | ---------------------------------------------------- |
| `--geo-db`    | Path to `GeoLite2-Country.mmdb` (default: cwd)       |
| `--filter`    | Initial BPF capture filter (default: `tcp or udp`)   |
| `--interface` | Pre-select a capture interface by name               |
| `-v`/`--verbose` | Enable debug logging                              |
| `--version`   | Print version and exit                               |

## Architecture

The code is split so the analysis logic is testable without a GUI or live
capture:

- **`flowflag/core.py`** — pure logic: `FlowTracker` (thread-safe flow/endpoint
  aggregation with expiry + size caps) and helpers (`is_private_ip`,
  `country_code_to_flag`, `make_flow_key`). No GUI or capture imports.
- **`flowflag/geo.py`** — optional MaxMind GeoLite2 wrapper with graceful
  fallback when the database or `geoip2` is unavailable.
- **`main.py`** — the CustomTkinter GUI and Scapy capture loop.

## Development

```bash
pip install pytest      # core tests need nothing else
python -m pytest -q
```

CI runs the test suite on Python 3.9 / 3.11 / 3.12 (see
`.github/workflows/ci.yml`).

## License

[MIT](LICENSE)
