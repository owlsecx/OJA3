package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// ═══════════════════════════════════════════════════════════════
// ENGINES
// ═══════════════════════════════════════════════════════════════

func heuristics(r *Report, fr fpResult) {
	if fr.blocked {
		r.AddFinding(Finding{ID: "JA3-BLOCK", Severity: SevHigh, Title: "Fingerprint on blocklist: " + fr.Block,
			Subject: firstNonEmpty(fr.SNI, fr.Flow), Evidence: firstNonEmpty(fr.JA3, fr.JA3S), ATTCK: []string{"T1071.001"},
			Remediation: "Investigate the host; this JA3 is flagged by the loaded blocklist."})
	}
	if fr.Kind != "client" || fr.ch == nil {
		return
	}
	ch := fr.ch
	grease := false
	for _, c := range ch.Ciphers {
		if isGREASE(c) {
			grease = true
		}
	}
	nc := len(noGREASE(ch.Ciphers))
	if nc <= 3 && nc > 0 {
		r.AddFinding(Finding{ID: "JA3-FEW", Severity: SevLow, Title: fmt.Sprintf("Very small cipher list (%d) — tool/scanner-like", nc),
			Subject: firstNonEmpty(ch.SNI, fr.Flow), Description: "Browsers offer many ciphers; a tiny list is typical of scripts, scanners or malware."})
	}
	if len(noGREASE(ch.Extensions)) == 0 {
		r.AddFinding(Finding{ID: "JA3-NOEXT", Severity: SevLow, Title: "ClientHello has no extensions (very old or crafted)",
			Subject: fr.Flow})
	}
	if ch.SNI == "" && clientNegVersion(ch) >= 0x0303 {
		r.AddFinding(Finding{ID: "JA3-NOSNI", Severity: SevLow, Title: "No SNI in a modern ClientHello",
			Subject: fr.Flow, Description: "Most clients send SNI; its absence can indicate direct-to-IP C2 or a scanner."})
	}
	if v := clientNegVersion(ch); v != 0 && v < 0x0303 {
		r.AddFinding(Finding{ID: "JA3-LEGACY", Severity: SevMedium, Title: "Legacy " + tlsVersionName(v) + " offered",
			Subject: fr.Flow, CWE: "CWE-327", ATTCK: []string{"T1071.001"}, Remediation: "Disable TLS < 1.2."})
	}
	var weak []string
	for _, c := range ch.Ciphers {
		if w, ok := weakCiphers[c]; ok {
			weak = append(weak, w)
		}
	}
	if len(weak) > 0 {
		r.AddFinding(Finding{ID: "JA3-WEAKCIPH", Severity: SevMedium, Title: fmt.Sprintf("Weak cipher(s) offered: %d", len(weak)),
			Subject: fr.Flow, Evidence: trunc(strings.Join(weak, ", "), 120), CWE: "CWE-327"})
	}
	if clientNegVersion(ch) >= 0x0303 && !grease && nc > 5 {
		r.AddFinding(Finding{ID: "JA3-NOGREASE", Severity: SevInfo, Title: "No GREASE values — not a modern mainstream browser",
			Subject: fr.Flow, Description: "Chrome/Firefox/Safari send GREASE; libraries and many tools do not."})
	}
}

func metaFor(r *Report, fr fpResult) {
	if fr.Kind == "client" {
		r.AddHL("JA3", fr.JA3)
		r.Add("JA3 string", fr.JA3Str)
		r.AddHL("JA4", fr.JA4)
		if fr.SNI != "" {
			r.Add("SNI", fr.SNI)
		}
		r.Add("TLS version", fr.Version)
		r.Add("Ciphers / Extensions", fmt.Sprintf("%d / %d (GREASE excluded)", fr.Ciphers, fr.Exts))
		if fr.ALPN != "" {
			r.Add("ALPN", fr.ALPN)
		}
	} else {
		r.AddHL("JA3S", fr.JA3S)
		r.Add("JA3S string", fr.JA3Str)
		r.Add("Version", fr.Version)
		if fr.sh != nil {
			r.Add("Chosen cipher", cipherName(fr.sh.Cipher))
		}
		if fr.ALPN != "" {
			r.Add("ALPN", fr.ALPN)
		}
	}
	if fr.blocked {
		r.AddHL("Blocklist", "MATCH — "+fr.Block)
	}
}

func decodedTables(r *Report, fr fpResult) {
	if fr.ch != nil {
		var rows [][]string
		for _, c := range fr.ch.Ciphers {
			rows = append(rows, []string{fmt.Sprintf("0x%04x", c), strconv.Itoa(int(c)), cipherName(c)})
		}
		r.SetTable([]string{"Cipher", "Dec", "Name"}, rows)
		var eb strings.Builder
		for _, e := range fr.ch.Extensions {
			fmt.Fprintf(&eb, "  %-8s %s\n", fmt.Sprintf("0x%04x", e), extName(e))
		}
		r.Body = "Extensions:\n" + eb.String()
	} else if fr.sh != nil {
		var eb strings.Builder
		for _, e := range fr.sh.Extensions {
			fmt.Fprintf(&eb, "  %-8s %s\n", fmt.Sprintf("0x%04x", e), extName(e))
		}
		r.Body = "ServerHello extensions:\n" + eb.String()
	}
}

func runHex(hexStr string, bl map[string]blockEntry) (*Report, error) {
	clean := strings.Map(func(ru rune) rune {
		if ru == ' ' || ru == '\n' || ru == '\r' || ru == '\t' || ru == ':' {
			return -1
		}
		return ru
	}, hexStr)
	b, err := hex.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("invalid hex: %v", err)
	}
	ht, body, err := handshakeBody(b)
	if err != nil {
		// maybe it's a bare handshake message without the record layer
		if len(b) > 4 && (b[0] == 1 || b[0] == 2) {
			ht = b[0]
			hlen := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
			body = b[4:]
			if hlen < len(body) {
				body = body[:hlen]
			}
		} else {
			return nil, errNotHello
		}
	}
	var fr fpResult
	switch ht {
	case 1:
		ch, err := parseClientHello(body)
		if err != nil {
			return nil, err
		}
		fr = fingerprintClient(ch, "hex input")
	case 2:
		sh, err := parseServerHello(body)
		if err != nil {
			return nil, err
		}
		fr = fingerprintServer(sh, "hex input")
	default:
		return nil, fmt.Errorf("handshake type %d is not a ClientHello or ServerHello", ht)
	}
	matchBlock(&fr, bl)
	r := newReport("TLS Fingerprint", fr.Kind+" hello")
	metaFor(r, fr)
	heuristics(r, fr)
	decodedTables(r, fr)
	r.Copy = firstNonEmpty(fr.JA3, fr.JA3S)
	return r, nil
}

type extracted struct {
	results []fpResult
}

func extractFromPcap(data []byte, bl map[string]blockEntry) (*extracted, uint32, error) {
	pkts, lt, err := readPcap(data)
	if err != nil {
		return nil, 0, err
	}
	ex := &extracted{}
	for _, p := range pkts {
		if len(p.payload) < 6 || p.payload[0] != 0x16 {
			continue
		}
		ht, body, err := handshakeBody(p.payload)
		if err != nil {
			continue
		}
		flow := fmt.Sprintf("%s:%d → %s:%d", p.src, p.sport, p.dst, p.dport)
		switch ht {
		case 1:
			if ch, err := parseClientHello(body); err == nil && len(ch.Ciphers) > 0 {
				fr := fingerprintClient(ch, flow)
				fr.ch.SrcIP, fr.ch.DstIP = p.src, p.dst
				matchBlock(&fr, bl)
				ex.results = append(ex.results, fr)
			}
		case 2:
			if sh, err := parseServerHello(body); err == nil {
				fr := fingerprintServer(sh, flow)
				matchBlock(&fr, bl)
				ex.results = append(ex.results, fr)
			}
		}
	}
	return ex, lt, nil
}

func runPcap(path string, bl map[string]blockEntry) (*Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	ex, lt, err := extractFromPcap(data, bl)
	if err != nil {
		return nil, err
	}
	r := newReport("PCAP Fingerprints", path)
	linkNames := map[uint32]string{1: "Ethernet", 101: "raw IP", 113: "Linux SLL", 276: "Linux SLL2"}
	r.Add("Link type", firstNonEmpty(linkNames[lt], fmt.Sprintf("%d", lt)))
	clients, servers, blocked := 0, 0, 0
	var rows [][]string
	for _, fr := range ex.results {
		if fr.Kind == "client" {
			clients++
		} else {
			servers++
		}
		if fr.blocked {
			blocked++
		}
		heuristics(r, fr)
		fp := fr.JA3
		if fr.Kind == "server" {
			fp = fr.JA3S
		}
		tag := ""
		if fr.blocked {
			tag = color(" ⚑", cRed+cBold)
		}
		if len(rows) < CFG.Rows {
			rows = append(rows, []string{fr.Kind, trunc(fr.Flow, 42), trunc(fr.SNI, 24), fp + tag, fr.JA4})
		}
	}
	r.AddHL("ClientHellos", strconv.Itoa(clients))
	r.AddHL("ServerHellos", strconv.Itoa(servers))
	if bl != nil {
		r.AddRaw("Blocklist hits", strconv.Itoa(blocked), float64(blocked), "", blocked > 0)
	}
	if len(ex.results) == 0 {
		r.Note("No TLS ClientHello/ServerHello found. Capture must be pcap (not pcapng) and contain the handshake.")
	}
	r.SetTable([]string{"Side", "Flow", "SNI", "JA3/JA3S", "JA4"}, rows)
	if len(r.Findings) == 0 && len(ex.results) > 0 {
		r.AddFinding(Finding{Severity: SevInfo, Title: "No suspicious fingerprints", Subject: path})
	}
	return r, nil
}

// ── live server fingerprint ─────────────────────────────────────

// broadClientHello builds a ClientHello offering common TLS1.2/1.3 parameters,
// so the server's ServerHello (and its JA3S) can be captured.
func broadClientHello(sni string) []byte {
	var body []byte
	u16 := func(v uint16) []byte { return []byte{byte(v >> 8), byte(v)} }
	body = append(body, 0x03, 0x03) // legacy_version TLS1.2
	rnd := make([]byte, 32)
	body = append(body, rnd...)
	body = append(body, 0x00) // session id len
	ciphers := []uint16{0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
		0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035, 0x000a}
	var cs []byte
	for _, c := range ciphers {
		cs = append(cs, u16(c)...)
	}
	body = append(body, u16(uint16(len(cs)))...)
	body = append(body, cs...)
	body = append(body, 0x01, 0x00) // compression: null

	var ext []byte
	addExt := func(t uint16, data []byte) {
		ext = append(ext, u16(t)...)
		ext = append(ext, u16(uint16(len(data)))...)
		ext = append(ext, data...)
	}
	if sni != "" {
		sniData := append([]byte{0x00}, append(u16(uint16(len(sni))), []byte(sni)...)...)
		addExt(0x0000, append(u16(uint16(len(sniData))), sniData...))
	}
	addExt(0x000b, []byte{0x01, 0x00})                                           // ec_point_formats: uncompressed
	groups := []byte{0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19} // x25519,p256,p384,p521
	addExt(0x000a, groups)
	sigs := []byte{0x00, 0x0c, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01}
	addExt(0x000d, sigs)
	addExt(0x002b, []byte{0x04, 0x03, 0x04, 0x03, 0x03}) // supported_versions: 1.3,1.2
	addExt(0x0033, keyShareX25519())                     // key_share
	addExt(0x002d, []byte{0x01, 0x01})                   // psk_key_exchange_modes
	addExt(0x0017, nil)                                  // extended_master_secret

	body = append(body, u16(uint16(len(ext)))...)
	body = append(body, ext...)

	hs := append([]byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	rec := append([]byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}, hs...)
	return rec
}

func keyShareX25519() []byte {
	key := make([]byte, 32)
	key[0] = 0x42
	entry := append([]byte{0x00, 0x1d, 0x00, 0x20}, key...) // group x25519, len 32
	return append([]byte{byte(len(entry) >> 8), byte(len(entry))}, entry...)
}

func runLive(ctx context.Context, target, sni string, bl map[string]blockEntry) (*Report, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		host, port = target, "443"
		target = net.JoinHostPort(host, port)
	}
	if sni == "" {
		sni = host
	}
	d := net.Dialer{Timeout: time.Duration(CFG.Timeout) * time.Second}
	conn, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %v", target, err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Duration(CFG.Timeout) * time.Second))
	if _, err := conn.Write(broadClientHello(sni)); err != nil {
		return nil, fmt.Errorf("send ClientHello: %v", err)
	}
	// read records until we see the ServerHello handshake
	buf := make([]byte, 0, 16384)
	tmp := make([]byte, 4096)
	var sh *serverHello
	for len(buf) < 65536 {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if ht, body, e := handshakeBody(buf); e == nil && ht == 2 {
				if s, e2 := parseServerHello(body); e2 == nil {
					sh = s
					break
				}
			}
		}
		if err != nil {
			break
		}
	}
	if sh == nil {
		return nil, errors.New("no ServerHello received (server may need a different ClientHello, or sent an alert)")
	}
	fr := fingerprintServer(sh, target)
	matchBlock(&fr, bl)
	r := newReport("Live Server Fingerprint", target+" (SNI "+sni+")")
	metaFor(r, fr)
	heuristics(r, fr)
	decodedTables(r, fr)
	r.Note("JA3S depends on OUR ClientHello; OJA3 sends a fixed broad hello so results are comparable across runs.")
	r.Copy = fr.JA3S
	return r, nil
}

func runCompare(a, b string) *Report {
	r := newReport("Compare Fingerprints", "")
	a, b = strings.ToLower(strings.TrimSpace(a)), strings.ToLower(strings.TrimSpace(b))
	r.Add("A", a)
	r.Add("B", b)
	if a == b {
		r.AddHL("Result", "IDENTICAL")
	} else {
		r.AddHL("Result", color("DIFFERENT", cRed+cBold))
		r.exitCode = 1
	}
	return r
}
