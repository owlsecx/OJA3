package main

import (
	"strings"
)

// ═══════════════════════════════════════════════════════════════
// FINGERPRINT RESULTS
// ═══════════════════════════════════════════════════════════════

type fpResult struct {
	Kind    string // client | server
	Flow    string
	SNI     string
	Version string
	JA3     string
	JA3Str  string
	JA3S    string
	JA4     string
	Ciphers int
	Exts    int
	ALPN    string
	ch      *clientHello
	sh      *serverHello
	Block   string
	blocked bool
}

func fingerprintClient(ch *clientHello, flow string) fpResult {
	s, d := ja3(ch)
	return fpResult{Kind: "client", Flow: flow, SNI: ch.SNI, Version: tlsVersionName(clientNegVersion(ch)),
		JA3: d, JA3Str: s, JA4: ja4(ch), Ciphers: len(noGREASE(ch.Ciphers)), Exts: len(noGREASE(ch.Extensions)),
		ALPN: cleanText(strings.Join(ch.ALPN, ",")), ch: ch}
}

// clientNegVersion is the highest version the client offers: the
// supported_versions extension decides when it is there.
func clientNegVersion(ch *clientHello) uint16 {
	var best uint16
	for _, v := range ch.SupportedVers {
		if !isGREASE(v) && v > best {
			best = v
		}
	}
	if best == 0 {
		return ch.LegacyVersion
	}
	return best
}

func fingerprintServer(sh *serverHello, flow string) fpResult {
	s, d := ja3s(sh)
	v := sh.Version
	if len(sh.SupportedVers) > 0 {
		v = sh.SupportedVers[0]
	}
	return fpResult{Kind: "server", Flow: flow, Version: tlsVersionName(v), JA3S: d, JA3Str: s,
		ALPN: cleanText(sh.ALPN), sh: sh}
}

func matchBlock(r *fpResult, bl map[string]blockEntry) {
	if bl == nil {
		return
	}
	h := r.JA3
	if r.Kind == "server" {
		h = r.JA3S
	}
	if e, ok := bl[strings.ToLower(h)]; ok {
		r.blocked = true
		r.Block = firstNonEmpty(e.desc, "listed")
	}
}
