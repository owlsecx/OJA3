package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
)

// ═══════════════════════════════════════════════════════════════
// INTERACTIVE MODULES
// ═══════════════════════════════════════════════════════════════

func loadBlocklistCfg() map[string]blockEntry {
	if CFG.Blocklist == "" {
		return nil
	}
	bl, err := loadBlocklist(CFG.Blocklist)
	if err != nil {
		warnMsg("Blocklist: " + err.Error())
		return nil
	}
	infoMsg(fmt.Sprintf("Loaded %d blocklist entries from %s", len(bl), filepath.Base(CFG.Blocklist)))
	return bl
}

func modulePcap(ctx context.Context) {
	printHeader("Fingerprint a PCAP")
	hintMsg("pcap or pcapng, IPv4 and IPv6. Capture the start of the connections.")
	section("Input")
	p := askFile("PCAP path")
	r, err := runPcap(p, loadBlocklistCfg())
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleHex(ctx context.Context) {
	printHeader("Decode a ClientHello / ServerHello")
	hintMsg("Paste the TLS record hex (starts 16 03 ..) or a bare handshake (01/02 ..).")
	section("Input")
	r, err := runHex(askMultiline("Hex"), loadBlocklistCfg())
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleLive(ctx context.Context) {
	printHeader("Live Server Fingerprint (JA3S)")
	hintMsg("Connects to the host, sends a standard ClientHello, fingerprints the ServerHello.")
	section("Target")
	target := askRequired("host[:port]  (default port 443)")
	sni := ask("SNI to send (Enter = use the host)")
	r, err := runLive(ctx, target, sni, loadBlocklistCfg())
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleBlocklist(ctx context.Context) {
	printHeader("Blocklist Scan")
	hintMsg("Load an abuse.ch SSLBL JA3 CSV or a plain MD5 list, then scan a pcap.")
	section("Blocklist")
	bp := askFile("Blocklist path")
	bl, err := loadBlocklist(bp)
	if !handleErr(err) {
		return
	}
	okMsg(fmt.Sprintf("Loaded %d JA3 hashes.", len(bl)))
	section("Capture")
	p := askFile("PCAP path")
	r, err := runPcap(p, bl)
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleCompare(ctx context.Context) {
	printHeader("Compare Two Fingerprints")
	section("Input")
	finishReport(runCompare(askRequired("Fingerprint A"), askRequired("Fingerprint B")))
}

func moduleCompareCaptures(ctx context.Context) {
	printHeader("Compare Two Captures")
	hintMsg("Shows the fingerprints that are new in the second capture, and those that are gone.")
	section("Input")
	a, b := askFile("Older capture"), askFile("Newer capture")
	r, err := runCompareCaptures(a, b, loadBlocklistCfg())
	if handleErr(err) {
		finishReport(r)
	}
}

func moduleReference(ctx context.Context) {
	printHeader("TLS Fingerprint Reference")
	section("JA3 (client)")
	kv("Formula", "MD5( version,ciphers,extensions,curves,pointformats )")
	kv("Fields", "decimal, '-'-joined; GREASE values are left out")
	section("JA3S (server)")
	kv("Formula", "MD5( version,cipher,extensions )")
	section("JA4 (client, TCP)")
	kv("Layout", "t<ver><d|i><cc><ec><alpn>_<sha256 sorted ciphers>_<sha256 exts+sigalgs>")
	kv("GREASE", "excluded from counts and hashes")
	section("Common extensions")
	var rows [][]string
	for _, e := range []uint16{0x0000, 0x000a, 0x000b, 0x000d, 0x0010, 0x002b, 0x0033, 0xff01} {
		rows = append(rows, []string{fmt.Sprintf("0x%04x", e), strconv.Itoa(int(e)), extNames[e]})
	}
	table([]string{"Hex", "Dec", "Name"}, rows, []string{cCyan, cDim, cWhite})
	section("Notes")
	hintMsg("GREASE (RFC 8701) marks Chromium browsers and Safari; Firefox, libraries and tools do not send it.")
	hintMsg("A JA3 is shared by every client built the same way — treat it as a hint, not proof.")
	hintMsg("Get a live JA3 blocklist from sslbl.abuse.ch (ja3_fingerprints.csv).")
}

func moduleDemo(ctx context.Context) {
	printHeader("Generate Demo PCAP")
	hintMsg("A browser-like ClientHello (with GREASE), a tool-like one, and a ServerHello.")
	data := demoPcap()
	p := saveToLocation(data, "ja3_demo.pcap")
	if p == "" {
		return
	}
	logResult("Generate Demo", p, fmt.Sprintf("%d bytes", len(data)))
	if askYN("Fingerprint it now?", true) {
		r, err := runPcap(p, loadBlocklistCfg())
		if handleErr(err) {
			finishReport(r)
		}
	}
}

var menuItems []menuItem

func init() {
	menuItems = []menuItem{
		{"1", cGreen, "Fingerprint PCAP", "JA3/JA3S/JA4 of every TLS hello", modulePcap},
		{"2", cGreen, "Decode Hello (hex)", "Paste a ClientHello/ServerHello", moduleHex},
		{"3", cGreen, "Live Server (JA3S)", "Fingerprint a server's ServerHello", moduleLive},
		{"4", cCyan, "Blocklist Scan", "Match a pcap against a JA3 blocklist", moduleBlocklist},
		{"5", cCyan, "Compare", "Compare two fingerprints", moduleCompare},
		{"6", cMagenta, "Reference", "JA3/JA3S/JA4 formulas, extensions", moduleReference},
		{"7", cMagenta, "Generate Demo PCAP", "Sample handshakes for testing", moduleDemo},
		{"8", cCyan, "Compare Captures", "New and gone fingerprints", moduleCompareCaptures},
		{"S", cYellow, "Settings", "Blocklist, rows, timeout", moduleSettings},
		{"H", cYellow, "History", "View & search past operations", showHistory},
		{"?", cBlue, "Help", "Usage guide", showHelp},
		{"X", cRed, "Exit", "", nil},
	}
}

func toolHelp(h helpBox) {
	h.Hdr("WHAT IT DOES")
	h.Rows("JA3  = MD5(version,ciphers,extensions,curves,pointformats)  — client",
		"JA3S = MD5(version,cipher,extensions)                        — server",
		"JA4  = FoxIO spec (sorted ciphers/extensions, ALPN, SNI flag)",
		"Capture with:  tcpdump -w tls.pcap 'tcp port 443'  (needs root)")
	h.End()
	h.Hdr("CLI USAGE  (scripting)")
	h.Rows("OJA3 --help",
		"OJA3 --pcap tls.pcap                      (all fingerprints)",
		"OJA3 --pcap tls.pcap --blocklist ja3.csv --json",
		"OJA3 --hex '160301...'                    (decode one hello)",
		"OJA3 --live example.com                   (server JA3S)",
		"OJA3 --live 10.0.0.5:8443 --sni api.local",
		"OJA3 --compare <ja3a> <ja3b>              OJA3 --demo out.pcap",
		"OJA3 --compare monday.pcap friday.pcapng  (new fingerprints)")
	h.End()
}
