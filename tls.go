package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ═══════════════════════════════════════════════════════════════
// TLS PARSING
// ═══════════════════════════════════════════════════════════════

func isGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

type clientHello struct {
	LegacyVersion uint16
	Ciphers       []uint16
	Extensions    []uint16
	Curves        []uint16 // supported_groups
	PointFormats  []uint16
	SigAlgs       []uint16
	SupportedVers []uint16
	ALPN          []string
	SNI           string
	SrcIP, DstIP  string
	SrcPort       uint16
}

type serverHello struct {
	Version       uint16
	Cipher        uint16
	Extensions    []uint16
	SupportedVers []uint16
	ALPN          string
	SrcIP, DstIP  string
}

var errNotHello = errors.New("not a TLS handshake ClientHello/ServerHello")

// handshakeMessage strips the TLS record and handshake headers and returns the
// handshake type (1=ClientHello, 2=ServerHello) and its body. A message may be
// spread over several records; complete is false when bytes are still missing.
func handshakeMessage(b []byte) (ht byte, body []byte, complete bool, err error) {
	if len(b) == 0 || b[0] != 0x16 || len(b) > 1 && b[1] != 0x03 { // content type 22 = handshake
		return 0, nil, false, errNotHello
	}
	var msg []byte
	for len(b) >= 5 && b[0] == 0x16 {
		n := int(binary.BigEndian.Uint16(b[3:5]))
		msg = append(msg, b[5:min(len(b), 5+n)]...)
		if len(msg) >= 1 && msg[0] != 1 && msg[0] != 2 {
			return msg[0], nil, true, nil
		}
		if len(msg) >= 4 {
			if want := 4 + (int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])); len(msg) >= want {
				return msg[0], msg[4:want], true, nil
			}
		}
		if 5+n >= len(b) {
			break
		}
		b = b[5+n:]
	}
	if len(msg) > 0 {
		ht = msg[0]
	}
	return ht, nil, false, nil
}

// cleanText makes names from the wire safe to print: control characters and
// broken UTF-8 become visible escapes.
func cleanText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		c, n := utf8.DecodeRuneInString(s[i:])
		if c == utf8.RuneError && n == 1 || !unicode.IsPrint(c) {
			fmt.Fprintf(&b, "\\x%02x", s[i:i+n])
		} else {
			b.WriteRune(c)
		}
		i += n
	}
	return b.String()
}

type reader struct {
	b   []byte
	pos int
	err bool
}

func (r *reader) u8() int {
	if r.pos+1 > len(r.b) {
		r.err = true
		return 0
	}
	v := int(r.b[r.pos])
	r.pos++
	return v
}
func (r *reader) u16() uint16 {
	if r.pos+2 > len(r.b) {
		r.err = true
		return 0
	}
	v := binary.BigEndian.Uint16(r.b[r.pos:])
	r.pos += 2
	return v
}
func (r *reader) bytes(n int) []byte {
	if n < 0 || r.pos+n > len(r.b) {
		r.err = true
		return nil
	}
	v := r.b[r.pos : r.pos+n]
	r.pos += n
	return v
}
func (r *reader) ok() bool { return !r.err }

func parseExtensions(r *reader, isClient bool, ch *clientHello, sh *serverHello) {
	if r.pos >= len(r.b) {
		return
	}
	extLen := int(r.u16())
	end := r.pos + extLen
	if end > len(r.b) {
		end = len(r.b)
	}
	for r.pos+4 <= end && r.ok() {
		et := r.u16()
		el := int(r.u16())
		if r.pos+el > end {
			break
		}
		data := r.bytes(el)
		if isClient {
			ch.Extensions = append(ch.Extensions, et)
		} else {
			sh.Extensions = append(sh.Extensions, et)
		}
		er := &reader{b: data}
		switch et {
		case 0x0000: // SNI
			if isClient && len(data) >= 5 {
				er.u16() // list len
				er.u8()  // type
				n := int(er.u16())
				if nm := er.bytes(n); nm != nil {
					ch.SNI = cleanText(string(nm))
				}
			}
		case 0x000a: // supported_groups
			if isClient {
				er.u16()
				for er.pos+2 <= len(data) {
					ch.Curves = append(ch.Curves, er.u16())
				}
			}
		case 0x000b: // ec_point_formats
			if isClient {
				n := er.u8()
				for i := 0; i < n && er.pos < len(data); i++ {
					ch.PointFormats = append(ch.PointFormats, uint16(er.u8()))
				}
			}
		case 0x000d: // signature_algorithms
			if isClient {
				er.u16()
				for er.pos+2 <= len(data) {
					ch.SigAlgs = append(ch.SigAlgs, er.u16())
				}
			}
		case 0x0010: // ALPN
			er.u16() // list len
			for er.pos < len(data) {
				n := er.u8()
				if p := er.bytes(n); p != nil {
					if isClient {
						ch.ALPN = append(ch.ALPN, string(p))
					} else if sh.ALPN == "" {
						sh.ALPN = string(p)
					}
				} else {
					break
				}
			}
		case 0x002b: // supported_versions
			if isClient {
				n := er.u8()
				for i := 0; i < n/2 && er.pos+2 <= len(data); i++ {
					ch.SupportedVers = append(ch.SupportedVers, er.u16())
				}
			} else if len(data) >= 2 {
				sh.SupportedVers = append(sh.SupportedVers, er.u16())
			}
		}
	}
	r.pos = end
}

func parseClientHello(body []byte) (*clientHello, error) {
	ch := &clientHello{}
	r := &reader{b: body}
	ch.LegacyVersion = r.u16()
	r.bytes(32) // random
	sid := r.u8()
	r.bytes(sid)
	csLen := int(r.u16())
	for i := 0; i < csLen/2; i++ {
		ch.Ciphers = append(ch.Ciphers, r.u16())
	}
	compLen := r.u8()
	r.bytes(compLen)
	parseExtensions(r, true, ch, nil)
	if !r.ok() && len(ch.Ciphers) == 0 {
		return nil, errNotHello
	}
	return ch, nil
}

func parseServerHello(body []byte) (*serverHello, error) {
	sh := &serverHello{}
	r := &reader{b: body}
	sh.Version = r.u16()
	r.bytes(32)
	sid := r.u8()
	r.bytes(sid)
	sh.Cipher = r.u16()
	r.u8() // compression
	parseExtensions(r, false, nil, sh)
	if !r.ok() && sh.Cipher == 0 {
		return nil, errNotHello
	}
	return sh, nil
}
