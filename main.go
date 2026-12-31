// ============================================================
//
//	              OJA3 — TLS Fingerprinting Lab
//	     JA3 | JA3S | JA4 | PCAP | Live | Blocklist
//	     ClientHello / ServerHello decoder | Compare
//
//	Author  : khaled.s.haddad
//	Website : owlsec.org
//	Version : 2.0.0
//	License : GPL-3.0
//	Go      : 1.21+  (standard library only)
//
//	- JA3 as in the reference implementation (GREASE left out)
//	- JA3S server fingerprint from the ServerHello
//	- JA4 client fingerprint (FoxIO specification)
//	- pcap and pcapng, IPv4 and IPv6, hellos spread over packets
//	- Live mode: fingerprint a server's ServerHello
//	- Blocklist matching (abuse.ch SSLBL CSV or a plain list)
//	- Heuristics: GREASE, cipher/extension counts, SNI, legacy TLS
//	- Comparison of fingerprints and of captures
//	- Reports: TXT/HTML/JSON/Markdown/CSV/SARIF
//
// ============================================================
package main

import (
	"path/filepath"
	"strconv"
)

const (
	appName    = "OJA3"
	appVersion = "2.0.0"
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
