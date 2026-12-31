package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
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
		r.AddFinding(Finding{ID: "JA3-NOGREASE", Severity: SevInfo, Title: "No GREASE values — not Chrome, Edge or Safari",
			Subject: fr.Flow, Description: "Chromium browsers and Safari send GREASE; Firefox, libraries and many tools do not."})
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
	ht, body, complete, err := handshakeMessage(b)
	if err != nil {
		// maybe it's a bare handshake message without the record layer
		if len(b) > 4 && (b[0] == 1 || b[0] == 2) {
			ht = b[0]
			hlen := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
			body = b[4:]
			if complete = hlen <= len(body); complete {
				body = body[:hlen]
			}
		} else {
			return nil, errNotHello
		}
	}
	if !complete {
		return nil, errors.New("the hello is cut off: a fingerprint of a part would be wrong")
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
	links   []uint32
	cut     int // hellos the capture holds only in part
}

func extractFromPcap(data []byte, bl map[string]blockEntry) (*extracted, error) {
	pkts, links, err := readCapture(data)
	if err != nil {
		return nil, err
	}
	hellos, cut := findHellos(pkts)
	ex := &extracted{links: links, cut: cut}
	for _, h := range hellos {
		var fr fpResult
		if h.kind == 1 {
			ch, err := parseClientHello(h.body)
			if err != nil || len(ch.Ciphers) == 0 {
				continue
			}
			ch.SrcIP, ch.DstIP = h.pkt.src, h.pkt.dst
			fr = fingerprintClient(ch, h.pkt.flow())
		} else {
			sh, err := parseServerHello(h.body)
			if err != nil {
				continue
			}
			fr = fingerprintServer(sh, h.pkt.flow())
		}
		matchBlock(&fr, bl)
		ex.results = append(ex.results, fr)
	}
	return ex, nil
}

func linkNames(links []uint32) string {
	names := map[uint32]string{0: "loopback", 108: "loopback", 1: "Ethernet", 12: "raw IP", 14: "raw IP", 101: "raw IP",
		228: "raw IPv4", 229: "raw IPv6", 113: "Linux SLL", 276: "Linux SLL2"}
	var out []string
	for _, l := range links {
		out = append(out, firstNonEmpty(names[l], fmt.Sprintf("%d (not supported)", l)))
	}
	return firstNonEmpty(strings.Join(out, ", "), "none")
}

func runPcap(path string, bl map[string]blockEntry) (*Report, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	ex, err := extractFromPcap(data, bl)
	if err != nil {
		return nil, err
	}
	r := newReport("PCAP Fingerprints", path)
	r.Add("Link type", linkNames(ex.links))
	clients, servers, blocked := 0, 0, 0
	var rows, short [][]string
	for _, fr := range ex.results {
		if fr.Kind == "client" {
			clients++
		} else {
			servers++
		}
		tag := ""
		if fr.blocked {
			blocked++
			tag = color(" ⚑", cRed+cBold)
		}
		heuristics(r, fr)
		fp := firstNonEmpty(fr.JA3, fr.JA3S)
		rows = append(rows, []string{fr.Kind, fr.Flow, fr.SNI, fp + tag, fr.JA4})
		short = append(short, []string{fr.Kind, trunc(fr.Flow, 46), trunc(fr.SNI, 24), fp + tag, fr.JA4})
	}
	r.AddHL("ClientHellos", strconv.Itoa(clients))
	r.AddHL("ServerHellos", strconv.Itoa(servers))
	if ex.cut > 0 {
		r.Add("Incomplete hellos", strconv.Itoa(ex.cut))
		r.Note("Incomplete hellos are not fingerprinted: packets are missing or were captured only in part.")
	}
	if bl != nil {
		r.AddRaw("Blocklist hits", strconv.Itoa(blocked), float64(blocked), "", blocked > 0)
	}
	if len(ex.results) == 0 {
		r.Note("No complete TLS ClientHello/ServerHello found. The capture must contain the start of the connections.")
	}
	r.SetTable([]string{"Side", "Flow", "SNI", "JA3/JA3S", "JA4"}, rows)
	r.colorRows = short
	if len(r.Findings) == 0 && len(ex.results) > 0 {
		r.AddFinding(Finding{Severity: SevInfo, Title: "No suspicious fingerprints", Subject: path})
	}
	return r, nil
}

// ── two captures ────────────────────────────────────────────────

type fpGroup struct {
	side, fp, ja3, names string
	count                [2]int
}

// runCompareCaptures lists the fingerprints that only one of two captures has.
// Clients are matched by JA4: browsers shuffle their extensions, so their JA3
// changes with every connection.
func runCompareCaptures(oldPath, newPath string, bl map[string]blockEntry) (*Report, error) {
	groups := map[string]*fpGroup{}
	var order []string
	for i, path := range []string{oldPath, newPath} {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		ex, err := extractFromPcap(data, bl)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		for _, fr := range ex.results {
			fp := firstNonEmpty(fr.JA4, fr.JA3S)
			key := fr.Kind + fp
			g := groups[key]
			if g == nil {
				g = &fpGroup{side: fr.Kind, fp: fp, ja3: firstNonEmpty(fr.JA3, fr.JA3S)}
				groups[key] = g
				order = append(order, key)
			}
			g.count[i]++
			if name := firstNonEmpty(fr.SNI, fr.Flow); !strings.Contains(g.names, name) && len(g.names) < 200 {
				g.names = strings.TrimPrefix(g.names+", "+name, ", ")
			}
		}
	}
	r := newReport("Compare Captures", oldPath+" → "+newPath)
	var rows, short [][]string
	fresh, gone, same := 0, 0, 0
	for _, state := range []string{"new", "gone", "both"} {
		for _, key := range order {
			g := groups[key]
			is := "both"
			if g.count[0] == 0 {
				is = "new"
			} else if g.count[1] == 0 {
				is = "gone"
			}
			if is != state {
				continue
			}
			switch is {
			case "new":
				fresh++
			case "gone":
				gone++
			default:
				same++
			}
			row := []string{is, g.side, g.fp, g.ja3, strconv.Itoa(g.count[0]), strconv.Itoa(g.count[1]), g.names}
			rows = append(rows, row)
			cut := slices.Clone(row)
			cut[6] = trunc(g.names, 40)
			short = append(short, cut)
		}
	}
	r.AddRaw("New fingerprints", strconv.Itoa(fresh), float64(fresh), "", true)
	r.Add("Gone", strconv.Itoa(gone))
	r.Add("In both", strconv.Itoa(same))
	r.SetTable([]string{"State", "Side", "JA4 / JA3S", "JA3 (first seen)", "Old", "New", "Seen with"}, rows)
	r.colorRows = short
	if fresh > 0 {
		r.exitCode = 1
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
		host, port = strings.Trim(target, "[]"), "443"
		target = net.JoinHostPort(host, port)
	}
	if sni == "" && net.ParseIP(host) == nil { // an address is no valid SNI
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
			ht, body, complete, e := handshakeMessage(buf)
			if e != nil {
				break
			}
			if complete && ht == 2 {
				sh, _ = parseServerHello(body)
				break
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
	r := newReport("Live Server Fingerprint", target+" (SNI "+firstNonEmpty(sni, "none")+")")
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
