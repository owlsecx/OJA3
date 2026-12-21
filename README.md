<h1 align="center">🦉 OJA3</h1>

<p align="center"><b>TLS Fingerprinting — JA3 · JA3S · JA4</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ORecon-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.21%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OJA3 fingerprints TLS clients and servers so you can spot malware, scanners and unusual software on your network. It reads every ClientHello and ServerHello in a packet capture, decodes raw hello hex, or connects to a live server to fingerprint its ServerHello. The resulting hashes are checked against JA3 blocklists such as abuse.ch SSLBL.


## ✨ Features

- Accurate JA3 (GREASE preserved, checked byte-for-byte against Salesforce pyja3) and JA3S server fingerprints
- JA4 and JA4S following the FoxIO spec (sorted ciphers/extensions, ALPN, SNI flag)
- PCAP reader (Ethernet, raw IP, Linux SLL) that extracts every ClientHello and ServerHello
- Live mode: sends a ClientHello to host:port and fingerprints the server reply
- Blocklist matching (abuse.ch SSLBL CSV or a plain hash list) plus heuristics for legacy TLS and scanner-like hellos
- Cipher-suite and extension reference, fingerprint compare mode, and TXT/JSON/MD/CSV/SARIF reports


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
```

Run `OJA3 --help` for the full list of options.


## 🗂️ Project layout

Go sources in `package main`: `banner`, `blocklist`, `cli`, `config`, `core`, `demo`, `engines`, `fingerprint`, `format`, `help`, `input`, `interactive`, `main`, `menu`, `names`, `pcap`, `reports`, `results`, `settings`, `tls`, `ui`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
