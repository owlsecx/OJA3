package main

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// ═══════════════════════════════════════════════════════════════
// JA3 / JA3S / JA4
// ═══════════════════════════════════════════════════════════════

func u16join(v []uint16, sep string) string {
	s := make([]string, len(v))
	for i, x := range v {
		s[i] = strconv.Itoa(int(x))
	}
	return strings.Join(s, sep)
}

// ja3 builds the JA3 string and MD5 digest. GREASE values are left out, as in
// the reference implementation: a client that uses GREASE has one JA3.
func ja3(ch *clientHello) (string, string) {
	str := fmt.Sprintf("%d,%s,%s,%s,%s", ch.LegacyVersion, u16join(noGREASE(ch.Ciphers), "-"),
		u16join(noGREASE(ch.Extensions), "-"), u16join(noGREASE(ch.Curves), "-"), u16join(ch.PointFormats, "-"))
	sum := md5.Sum([]byte(str))
	return str, hex.EncodeToString(sum[:])
}

func ja3s(sh *serverHello) (string, string) {
	str := fmt.Sprintf("%d,%d,%s", sh.Version, sh.Cipher, u16join(sh.Extensions, "-"))
	sum := md5.Sum([]byte(str))
	return str, hex.EncodeToString(sum[:])
}

func noGREASE(v []uint16) []uint16 {
	out := make([]uint16, 0, len(v))
	for _, x := range v {
		if !isGREASE(x) {
			out = append(out, x)
		}
	}
	return out
}

func ja4Version(ch *clientHello) string {
	return map[uint16]string{0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3", 0x0002: "s2"}[clientNegVersion(ch)]
}

func hexSorted(v []uint16) string {
	s := make([]string, len(v))
	for i, x := range v {
		s[i] = fmt.Sprintf("%04x", x)
	}
	sort.Strings(s)
	return strings.Join(s, ",")
}

func hexOrder(v []uint16) string {
	s := make([]string, len(v))
	for i, x := range v {
		s[i] = fmt.Sprintf("%04x", x)
	}
	return strings.Join(s, ",")
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

// ja4 implements the FoxIO JA4 fingerprint (TCP).
func ja4(ch *clientHello) string {
	ver := ja4Version(ch)
	if ver == "" {
		ver = "00"
	}
	sni := "i"
	if slices.Contains(ch.Extensions, 0x0000) {
		sni = "d"
	}
	ciphers := noGREASE(ch.Ciphers)
	// extension count includes SNI and ALPN but not GREASE
	exts := noGREASE(ch.Extensions)
	cc := min(len(ciphers), 99)
	ec := min(len(exts), 99)
	alpn := "00"
	if len(ch.ALPN) > 0 && ch.ALPN[0] != "" {
		a := ch.ALPN[0]
		first, last := a[0], a[len(a)-1]
		if isAlnum(first) && isAlnum(last) {
			alpn = string([]byte{first, last})
		} else { // not text: first and last digit of its hex form
			h := hex.EncodeToString([]byte(a))
			alpn = h[:1] + h[len(h)-1:]
		}
	}
	a := fmt.Sprintf("t%s%s%02d%02d%s", ver, sni, cc, ec, alpn)
	bHash := "000000000000"
	if len(ciphers) > 0 {
		h := sha256.Sum256([]byte(hexSorted(ciphers)))
		bHash = hex.EncodeToString(h[:])[:12]
	}
	// JA4_c: extensions sorted, minus SNI(0000) and ALPN(0010); then sig algs in order
	var extForC []uint16
	for _, e := range exts {
		if e != 0x0000 && e != 0x0010 {
			extForC = append(extForC, e)
		}
	}
	cStr := hexSorted(extForC)
	if len(ch.SigAlgs) > 0 {
		cStr += "_" + hexOrder(noGREASE(ch.SigAlgs))
	}
	cHash := "000000000000"
	if len(extForC) > 0 {
		h := sha256.Sum256([]byte(cStr))
		cHash = hex.EncodeToString(h[:])[:12]
	}
	return fmt.Sprintf("%s_%s_%s", a, bHash, cHash)
}
