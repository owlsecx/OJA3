// ============================================================
//
//	              OJA3 — TLS Fingerprinting Lab
//	  JA3 | JA3S | JA4 | JA4S | PCAP | Live | Blocklist
//	     ClientHello / ServerHello decoder | Compare
//
//	Author  : khaled.s.haddad
//	Website : owlsec.org
//	Version : 1.0  — Professional Edition
//	License : GPL-3.0
//	Go      : 1.21+  (standard library only)
//
//	Changelog v1.0
//	─────────────────────────────────────────────────────────
//	[NEW]  OWL Professional UI: cyan/magenta palette, ANSI
//	       Shadow banner, ◈ headers, ┌─ sections, help screen
//	[NEW]  Correct JA3 (GREASE preserved, decimal fields) —
//	       verified byte-for-byte against Salesforce pyja3
//	[NEW]  JA3S server fingerprint from ServerHello
//	[NEW]  JA4 and JA4S (FoxIO spec: sorted ciphers / extensions,
//	       ALPN, SNI flag, version from supported_versions)
//	[NEW]  PCAP reader (Ethernet / raw IP / Linux SLL, little- and
//	       big-endian) extracting every ClientHello & ServerHello
//	[NEW]  Live mode: connect to host:port, send a broad
//	       ClientHello, fingerprint the server's ServerHello (JA3S)
//	[NEW]  Blocklist matching (abuse.ch SSLBL JA3 CSV or a plain
//	       hash list) with HIGH findings on a hit
//	[NEW]  Heuristics: GREASE use, cipher/extension counts, SNI,
//	       legacy TLS, scanner-like hellos
//	[NEW]  Cipher-suite & extension name reference, compare mode
//	[NEW]  Reports: TXT/JSON/Markdown/CSV/SARIF, clipboard,
//	       history, settings; full CLI mode
//	[FIX]  v1 filtered GREASE out of JA3 (wrong digest) and used
//	       MD5 with a non-standard JA4 layout
//	[FIX]  v1 shipped fabricated "malicious" JA3 hashes — removed;
//	       detection is now blocklist- and heuristic-based
//
// ============================================================
package main

import (
	"path/filepath"
	"strconv"
)

const (
	appName    = "OJA3"
	appVersion = "1.0"
	appAuthor  = "khaled.s.haddad"
	appWebsite = "owlsec.org"
	appTagline = "TLS Fingerprinting — JA3 · JA3S · JA4"
	appModules = "JA3 │ JA3S │ JA4 │ PCAP │ Live │ Blocklist │ Decode"
	bannerWord = "OJA3"
)

type Config struct {
	Blocklist  string `json:"blocklist_path"`
	Rows       int    `json:"table_rows"`
	Timeout    int    `json:"timeout_sec"`
	SaveDir    string `json:"save_dir"`
	Clipboard  bool   `json:"clipboard"`
	MaxHistory int    `json:"max_history"`
	UTC        bool   `json:"utc_timestamps"`
}

func defaultConfig() Config {
	return Config{Rows: 80, Timeout: 8, SaveDir: filepath.Join(homeDir, "Documents"), Clipboard: true, MaxHistory: 500}
}

func (c *Config) sanitize() {
	c.Rows = max(10, min(c.Rows, 5000))
	c.Timeout = max(1, min(c.Timeout, 120))
}

func toolSettings() []setting {
	return []setting{
		{"Default blocklist", func() string { return firstNonEmpty(CFG.Blocklist, "(none)") }, func() {
			p := cleanPath(ask("Blocklist path (abuse.ch JA3 CSV or hash list, '-' clears)"))
			if p == "-" || p == "" {
				CFG.Blocklist = ""
			} else {
				CFG.Blocklist = p
			}
		}},
		{"Rows in tables", func() string { return strconv.Itoa(CFG.Rows) }, func() {
			CFG.Rows = askInt("Rows in tables", CFG.Rows, 10, 5000)
		}},
		{"Network timeout (s)", func() string { return strconv.Itoa(CFG.Timeout) }, func() {
			CFG.Timeout = askInt("Network timeout (s)", CFG.Timeout, 1, 120)
		}},
	}
}
