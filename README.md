<h1 align="center">🦉 OJA3</h1>

<p align="center"><b>TLS Fingerprinting — JA3 · JA3S · JA4</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ORecon-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.21%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OJA3/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OJA3 fingerprints TLS clients and servers so you can spot malware, scanners and unusual software on your network. It reads every ClientHello and ServerHello in a packet capture, decodes raw hello hex, or connects to a live server to fingerprint its ServerHello. The resulting hashes are checked against JA3 blocklists such as abuse.ch SSLBL.


## ✨ Features

- JA3 as in the Salesforce reference (GREASE left out) and JA3S server fingerprints
- JA4 client fingerprint following the FoxIO spec (sorted ciphers/extensions, ALPN, SNI flag)
- Reads pcap and pcapng, IPv4 and IPv6 (Ethernet, VLAN, raw IP, loopback, Linux SLL), and joins hellos spread over several packets; incomplete ones are counted, not guessed
- Live mode: sends a ClientHello to host:port and fingerprints the server reply
- Blocklist matching (abuse.ch SSLBL CSV or a plain hash list) plus heuristics for legacy TLS and scanner-like hellos
- Cipher-suite and extension reference, comparison of two fingerprints or two captures, and self-contained HTML plus TXT/JSON/MD/CSV/SARIF reports


## ⚙️ Requirements

- **Linux**
- From source: **Go 1.21+** (standard library only)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OJA3.git
cd OJA3
go build -o OJA3 .
./OJA3
```

## 🚀 Usage

```bash
OJA3                                       # interactive menu
OJA3 --pcap capture.pcap --blocklist sslbl_ja3.csv
OJA3 --live example.com:443
OJA3 --compare <hashA> <hashB>
OJA3 --compare monday.pcap friday.pcapng   # fingerprints that are new (exit code 1)
OJA3 --pcap capture.pcapng --save report.html
```

Run `OJA3 --help` for the full list of options.


## 🗂️ Project layout

Go sources in `package main`: `banner`, `blocklist`, `cli`, `config`, `core`, `demo`, `engines`, `fingerprint`, `format`, `help`, `html`, `input`, `interactive`, `main`, `menu`, `names`, `pcap`, `reports`, `results`, `settings`, `tls`, `ui`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OJA3/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
