# Operation DarkLeaf — End-to-End Forensic Investigation

## Overview
A full-scope digital forensics and incident response (DFIR) investigation into the **DarkLeaf** intrusion targeting **BrightLeaf Organics**. This repository contains the automated triage scripts, detection rules, and forensic documentation reconstructing the attack across network traffic (`lecture-file.pcap`), SSH authentication logs (`lecture-file.log`), and a FAT12 disk image (`lecture-file.img`).

## Key Findings & Indicators of Compromise (IOCs)
- **Attacker IP:** `45.77.201.9`
- **Compromised Account:** `backup_svc` (plaintext FTP credential reuse into SSH)
- **Captured FTP Credentials:** `backup_svc` : `Spr1ng#Backup2026`
- **Hidden C2 Domain:** `update.darkleaf-c2.net` (Base64-encoded in HTTP `X-Update` header: `dXBkYXRlLmRhcmtsZWFmLWMyLm5ldA==`)
- **C2 Beacon Endpoint:** `GET /gate.php?id=BL12` (`Host: cdn-mirror.example`)
- **Persistence Mechanism:** Root `crontab` executing periodic HTTP C2 beacons
- **Staged Files:** `customers.csv`, `payroll_2026.xlsx`, `vpn_keys.zip` (recovered via deleted FAT12 entry `?TAGING.TXT`)
- **Disk Image SHA-256:** `048d855597d5345e58498caa71e8959862c694f38b7392ead7aac342998162de`

## Repository Structure
```text
Operation-DarkLeaf-Repo/
├── README.md
├── rules/
│   └── darkleaf_c2.rules          # Suricata / Snort IDS detection rule
└── scripts/
    └── forensic_triage.py         # Automated evidence triage & C2 decoder script
```

## Usage
Run the forensic triage helper against the evidence files in your isolated lab VM:
```bash
python3 scripts/forensic_triage.py --img lecture-file.img --log lecture-file.log --pcap lecture-file.pcap
```
