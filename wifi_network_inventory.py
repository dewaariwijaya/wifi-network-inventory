#!/usr/bin/env python3
"""
wifi-network-inventory - list devices on YOUR home network from your
computer's ARP / neighbour table, and flag MAC addresses you have not
labelled as known.

Passive and local only: this tool never scans, pings, or probes the
network. It only reads the ARP/neighbour cache your operating system
already keeps (Linux /proc/net/arp or `ip neigh`, macOS / Windows
`arp -a`), or a saved copy of that output you give it with --file.

Authorised use only: run it on your own computer, on your own network.
"""

import argparse
import ipaddress
import json
import platform
import re
import subprocess
import sys
from pathlib import Path

# A small built-in hint list of well-known MAC vendor prefixes (OUI).
# Hints only - vendors own many prefixes, and this list is not complete.
VENDOR_HINTS = {
    "00:1B:63": "Apple",
    "3C:15:C2": "Apple",
    "F0:18:98": "Apple",
    "00:1A:11": "Google",
    "F4:F5:D8": "Google",
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    "00:50:56": "VMware (virtual machine)",
    "00:0C:29": "VMware (virtual machine)",
    "08:00:27": "VirtualBox (virtual machine)",
    "00:14:22": "Dell",
    "00:1B:21": "Intel",
    "50:C7:BF": "TP-Link",
    "00:14:6C": "Netgear",
    "00:1F:C6": "ASUS",
    "5C:3C:27": "Samsung",
    "00:12:47": "Samsung",
}

MAC_RE = re.compile(
    r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"
    r"|\b[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\b"
)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

SAMPLE_ARP = """\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         50:c7:bf:11:22:33     *        wlan0
192.168.1.10     0x1         0x2         00:1b:63:44:55:66     *        wlan0
192.168.1.12     0x1         0x2         b8:27:eb:77:88:99     *        wlan0
192.168.1.23     0x1         0x2         3c:15:c2:aa:bb:cc     *        wlan0
192.168.1.47     0x1         0x2         02:4a:91:0d:3e:5f     *        wlan0
192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        wlan0
"""

SAMPLE_KNOWN = {
    "50:c7:bf:11:22:33": "Router",
    "00:1b:63:44:55:66": "My laptop",
    "b8:27:eb:77:88:99": "Raspberry Pi",
    "3c:15:c2:aa:bb:cc": "My phone",
}

SAMPLE_CLEAN_ARP = """\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         50:c7:bf:11:22:33     *        wlan0
192.168.1.10     0x1         0x2         00:1b:63:44:55:66     *        wlan0
"""


def normalise_mac(raw):
    """Return a MAC as AA:BB:CC:DD:EE:FF, or None if it is not one."""
    digits = re.sub(r"[^0-9A-Fa-f]", "", raw)
    if len(digits) != 12:
        return None
    digits = digits.upper()
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


def mac_notes(mac):
    """Plain-English notes about a MAC address itself."""
    notes = []
    first_octet = int(mac.split(":")[0], 16)
    if mac == "FF:FF:FF:FF:FF:FF":
        notes.append("broadcast address (not a real device)")
    elif first_octet & 0x01:
        notes.append("multicast address (not a single device)")
    if first_octet & 0x02 and mac != "FF:FF:FF:FF:FF:FF":
        notes.append(
            "locally administered / randomised MAC "
            "(common for phones using Wi-Fi privacy)"
        )
    vendor = VENDOR_HINTS.get(mac[:8])
    if vendor:
        notes.append(f"vendor hint: {vendor}")
    return notes


def parse_arp_text(text):
    """
    Parse ARP / neighbour output in the common formats:
    Linux /proc/net/arp, Linux `ip neigh`, macOS `arp -a`,
    Windows `arp -a`, and generic lines containing an IP and a MAC.
    Returns a list of {"ip": ..., "mac": ...} dicts, de-duplicated.
    """
    devices = []
    seen = set()
    for line in text.splitlines():
        if "(incomplete)" in line.lower():
            continue
        mac_match = MAC_RE.search(line)
        ip_match = IP_RE.search(line)
        if not mac_match or not ip_match:
            continue
        mac = normalise_mac(mac_match.group(0))
        ip = ip_match.group(0)
        if mac is None or mac == "00:00:00:00:00:00":
            continue  # incomplete / unresolved entry
        if mac == "FF:FF:FF:FF:FF:FF" or int(mac.split(":")[0], 16) & 0x01:
            continue  # broadcast / multicast address, not a device
        try:
            ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        key = (ip, mac)
        if key in seen:
            continue
        seen.add(key)
        devices.append({"ip": ip, "mac": mac})
    devices.sort(key=lambda d: (int(ipaddress.IPv4Address(d["ip"])), d["mac"]))
    return devices


def read_local_arp():
    """Read this computer's own ARP / neighbour table. No scanning."""
    system = platform.system()
    if system == "Linux":
        proc = Path("/proc/net/arp")
        if proc.exists():
            return proc.read_text(errors="replace"), "/proc/net/arp"
        for cmd in (["ip", "neigh", "show"], ["arp", "-a"]):
            try:
                out = subprocess.run(cmd, capture_output=True, text=True,
                                     timeout=10)
            except (OSError, subprocess.TimeoutExpired):
                continue
            if out.returncode == 0 and out.stdout.strip():
                return out.stdout, " ".join(cmd)
        raise RuntimeError(
            "could not read /proc/net/arp and neither `ip neigh` nor "
            "`arp -a` worked on this machine"
        )
    # macOS and Windows both ship `arp -a`.
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True,
                             timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"could not run `arp -a`: {exc}") from exc
    if out.returncode != 0:
        raise RuntimeError(f"`arp -a` failed: {out.stderr.strip()}")
    return out.stdout, "arp -a"


def load_known(path):
    """
    Load your known-devices list. Accepted formats:
    - JSON object: {"aa:bb:cc:dd:ee:ff": "My laptop", ...}
    - CSV / text lines: aa:bb:cc:dd:ee:ff,My laptop   (label optional)
    Lines starting with # are comments in the text format.
    """
    text = Path(path).read_text(errors="replace")
    known = {}
    stripped = text.strip()
    if stripped.startswith("{"):
        data = json.loads(stripped)
        if not isinstance(data, dict):
            raise ValueError("known-devices JSON must be an object "
                             "mapping MAC address to label")
        items = data.items()
    else:
        items = []
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = re.split(r"[,;\t]", line, maxsplit=1)
            items.append((parts[0].strip(),
                          parts[1].strip() if len(parts) > 1 else ""))
    for raw_mac, label in items:
        mac = normalise_mac(str(raw_mac))
        if mac is None:
            raise ValueError(f"not a valid MAC address in known list: "
                             f"{raw_mac!r}")
        known[mac] = str(label) if label else "known device"
    return known


def build_report(devices, known, source):
    rows = []
    findings = []
    for device in devices:
        mac = device["mac"]
        label = known.get(mac)
        notes = mac_notes(mac)
        is_real_device = mac != "FF:FF:FF:FF:FF:FF" and not (
            int(mac.split(":")[0], 16) & 0x01
        )
        status = "known" if label else "UNKNOWN"
        rows.append({
            "ip": device["ip"],
            "mac": mac,
            "status": status,
            "label": label or "",
            "notes": notes,
        })
        if is_real_device and not label:
            findings.append(
                f"Unknown device {device['ip']} ({mac}) is in your ARP "
                f"table but not in your known-devices list."
            )
    unknown = sum(1 for r in rows if r["status"] == "UNKNOWN"
                  and r["mac"] != "FF:FF:FF:FF:FF:FF"
                  and not (int(r["mac"].split(":")[0], 16) & 0x01))
    return {
        "source": source,
        "device_count": len(rows),
        "known_count": len(rows) - sum(1 for r in rows
                                       if r["status"] == "UNKNOWN"),
        "unknown_count": unknown,
        "devices": rows,
        "findings": findings,
    }


def print_report(report):
    print(f"Wi-Fi / home network inventory (source: {report['source']})")
    print("Passive read of your own ARP table - no scanning was done.")
    print()
    if not report["devices"]:
        print("No devices found. Your ARP table may be empty because this "
              "computer has not talked to anything on the network yet - "
              "browse a page or open your router's admin page, then run "
              "this again.")
        return
    width_ip = max(len(r["ip"]) for r in report["devices"])
    for row in report["devices"]:
        label = row["label"] or "-"
        print(f"  {row['ip']:<{width_ip}}  {row['mac']}  "
              f"{row['status']:<7}  {label}")
        for note in row["notes"]:
            print(f"  {'':<{width_ip}}  {'':<17}  note: {note}")
    print()
    print(f"{report['device_count']} device(s): "
          f"{report['known_count']} known, "
          f"{report['unknown_count']} unknown.")
    if report["findings"]:
        print()
        print("Findings:")
        for finding in report["findings"]:
            print(f"  - {finding}")
        print()
        print("An unknown entry is often innocent: a guest's phone, a "
              "smart TV, or your own phone using a randomised Wi-Fi MAC. "
              "If you recognise it, add it to your known-devices list. "
              "If you do not, check your router's connected-devices page "
              "and consider changing your Wi-Fi password.")
    else:
        print("Every device is in your known-devices list.")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="List devices on your home network from your own "
                    "ARP table and flag unknown MAC addresses. "
                    "Passive and local only - no scanning."
    )
    parser.add_argument("--file", metavar="PATH",
                        help="read saved ARP output from a file instead "
                             "of this computer's live ARP table")
    parser.add_argument("--known", metavar="PATH",
                        help="known-devices list (JSON object or "
                             "MAC,label lines) used to label devices")
    parser.add_argument("--sample", action="store_true",
                        help="run on bundled sample data (one unknown "
                             "device) - no network access")
    parser.add_argument("--sample-clean", action="store_true",
                        help="run on bundled sample data where every "
                             "device is known")
    parser.add_argument("--init-known", metavar="PATH",
                        help="write a known-devices template (JSON) "
                             "listing every device found, ready for you "
                             "to label, then exit")
    parser.add_argument("--json", action="store_true",
                        help="print the report as JSON")
    args = parser.parse_args(argv)

    if args.sample and args.sample_clean:
        parser.error("use only one of --sample and --sample-clean")
    if (args.sample or args.sample_clean) and (args.file or args.known):
        parser.error("--sample/--sample-clean use bundled data; "
                     "do not combine them with --file or --known")

    try:
        if args.sample:
            text, source = SAMPLE_ARP, "bundled sample"
            known = {normalise_mac(k): v for k, v in SAMPLE_KNOWN.items()}
        elif args.sample_clean:
            text, source = SAMPLE_CLEAN_ARP, "bundled clean sample"
            known = {normalise_mac(k): v for k, v in SAMPLE_KNOWN.items()}
        elif args.file:
            text = Path(args.file).read_text(errors="replace")
            source = args.file
            known = load_known(args.known) if args.known else {}
        else:
            text, source = read_local_arp()
            known = load_known(args.known) if args.known else {}
    except FileNotFoundError as exc:
        print(f"error: file not found: {exc.filename}", file=sys.stderr)
        return 2
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    devices = parse_arp_text(text)
    report = build_report(devices, known, source)

    if args.init_known:
        template = {row["mac"].lower(): row["label"] or "label me"
                    for row in report["devices"]}
        try:
            Path(args.init_known).write_text(
                json.dumps(template, indent=2) + "\n")
        except OSError as exc:
            print(f"error: could not write {args.init_known}: {exc}",
                  file=sys.stderr)
            return 2
        print(f"Wrote {len(template)} device(s) to {args.init_known}. "
              f"Edit the labels, then run with --known {args.init_known}.")
        return 0

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)
    return 1 if report["unknown_count"] else 0


if __name__ == "__main__":
    sys.exit(main())
