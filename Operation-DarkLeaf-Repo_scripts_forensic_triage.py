#!/usr/bin/env python3
"""
Operation DarkLeaf — Automated Forensic Triage & IOC Extractor
Parses FAT12 disk image deleted entries, SSH authentication logs, and PCAP HTTP/FTP indicators.
"""

import argparse
import base64
import hashlib
import os
import re
import struct


def verify_sha256(filepath: str) -> str:
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_fat12_deleted(img_path: str) -> None:
    print(f"[*] Inspecting Disk Image: {img_path}")
    print(f"    SHA-256: {verify_sha256(img_path)}")
    data = open(img_path, "rb").read()
    bps = struct.unpack_from("<H", data, 11)[0]
    spc = data[13]
    reserved = struct.unpack_from("<H", data, 14)[0]
    nfats = data[16]
    root_entries = struct.unpack_from("<H", data, 17)[0]
    spf = struct.unpack_from("<H", data, 22)[0]

    root_sectors = ((root_entries * 32) + (bps - 1)) // bps
    first_root = (reserved + nfats * spf) * bps
    first_data = (reserved + nfats * spf + root_sectors) * bps

    for off in range(first_root, first_root + root_sectors * bps, 32):
        entry = data[off : off + 32]
        if len(entry) < 32 or entry[0] == 0x00:
            break
        if entry[11] == 0x0F:
            continue
        deleted = entry[0] == 0xE5
        name = ("?" + entry[1:8].decode("ascii", "replace") if deleted else entry[:8].decode("ascii", "replace")).strip()
        ext = entry[8:11].decode("ascii", "replace").strip()
        cluster = struct.unpack_from("<H", entry, 26)[0]
        size = struct.unpack_from("<I", entry, 28)[0]
        if cluster >= 2:
            raw = data[first_data + (cluster - 2) * spc * bps : first_data + (cluster - 1) * spc * bps][:size]
            status = "DELETED" if deleted else "ACTIVE"
            print(f"    [{status}] {name}.{ext} ({size} bytes, cluster {cluster}):")
            print(raw.decode("utf-8", "replace").strip())


def parse_ssh_log(log_path: str) -> None:
    print(f"\n[*] Inspecting SSH Authentication Log: {log_path}")
    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if any(k in line for k in ("Failed password", "Accepted", "sudo", "crontab", "CRON")):
                print("   ", line.strip())


def parse_pcap_strings(pcap_path: str) -> None:
    print(f"\n[*] Inspecting PCAP Indicators: {pcap_path}")
    raw = open(pcap_path, "rb").read().decode("latin-1")
    for pattern in (r"USER \S+", r"PASS \S+", r"GET /gate\.php\S+", r"X-Update: ([A-Za-z0-9+/=]+)"):
        for match in re.finditer(pattern, raw):
            found = match.group(0)
            print("   ", found)
            if found.startswith("X-Update:"):
                b64_val = match.group(1)
                decoded = base64.b64decode(b64_val).decode("utf-8", "replace")
                print(f"    -> Decoded Hidden C2 Domain: {decoded}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Operation DarkLeaf Forensic Triage Helper")
    parser.add_argument("--img", help="Path to FAT12 disk image (.img)")
    parser.add_argument("--log", help="Path to SSH auth log (.log)")
    parser.add_argument("--pcap", help="Path to packet capture (.pcap)")
    args = parser.parse_args()

    if args.img and os.path.exists(args.img):
        inspect_fat12_deleted(args.img)
    if args.log and os.path.exists(args.log):
        parse_ssh_log(args.log)
    if args.pcap and os.path.exists(args.pcap):
        parse_pcap_strings(args.pcap)


if __name__ == "__main__":
    main()
