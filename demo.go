package main

import (
	"encoding/binary"
	"net"
)

// ═══════════════════════════════════════════════════════════════
// DEMO
// ═══════════════════════════════════════════════════════════════

func demoPcap() []byte {
	// two ClientHellos (a browser-like one with GREASE, a minimal tool-like one)
	// and a ServerHello, wrapped as Ethernet/IPv4/TCP in a little-endian pcap.
	browser := buildDemoClient(true)
	tool := buildDemoClient(false)
	server := buildDemoServer()
	var pkts [][]byte
	pkts = append(pkts, tcpPacket("10.0.0.5", "93.184.216.34", 51000, 443, browser))
	pkts = append(pkts, tcpPacket("93.184.216.34", "10.0.0.5", 443, 51000, server))
	pkts = append(pkts, tcpPacket("10.0.0.5", "45.33.32.156", 51001, 443, tool))
	var out []byte
	hdr := make([]byte, 24)
	binary.LittleEndian.PutUint32(hdr, 0xa1b2c3d4)
	binary.LittleEndian.PutUint16(hdr[4:], 2)
	binary.LittleEndian.PutUint16(hdr[6:], 4)
	binary.LittleEndian.PutUint32(hdr[20:], 1) // Ethernet
	out = append(out, hdr...)
	for _, p := range pkts {
		rec := make([]byte, 16)
		binary.LittleEndian.PutUint32(rec[8:], uint32(len(p)))
		binary.LittleEndian.PutUint32(rec[12:], uint32(len(p)))
		out = append(out, rec...)
		out = append(out, p...)
	}
	return out
}

func buildDemoClient(browser bool) []byte {
	u16 := func(v uint16) []byte { return []byte{byte(v >> 8), byte(v)} }
	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	var ciphers []uint16
	if browser {
		ciphers = []uint16{0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035}
	} else {
		ciphers = []uint16{0xc02f, 0xc030, 0x009c}
	}
	var cs []byte
	for _, c := range ciphers {
		cs = append(cs, u16(c)...)
	}
	body = append(body, u16(uint16(len(cs)))...)
	body = append(body, cs...)
	body = append(body, 0x01, 0x00)
	var ext []byte
	addExt := func(t uint16, d []byte) {
		ext = append(ext, u16(t)...)
		ext = append(ext, u16(uint16(len(d)))...)
		ext = append(ext, d...)
	}
	if browser {
		ext = append(ext, u16(0x0a0a)...)
		ext = append(ext, 0x00, 0x00)
	}
	sni := "example.com"
	sniData := append([]byte{0x00}, append(u16(uint16(len(sni))), []byte(sni)...)...)
	addExt(0x0000, append(u16(uint16(len(sniData))), sniData...))
	addExt(0x000b, []byte{0x01, 0x00})
	addExt(0x000a, []byte{0x00, 0x04, 0x00, 0x1d, 0x00, 0x17})
	addExt(0x000d, []byte{0x00, 0x04, 0x04, 0x03, 0x08, 0x04})
	if browser {
		addExt(0x0010, []byte{0x00, 0x0b, 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'})
		addExt(0x002b, []byte{0x04, 0x03, 0x04, 0x03, 0x03})
	}
	body = append(body, u16(uint16(len(ext)))...)
	body = append(body, ext...)
	hs := append([]byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

func buildDemoServer() []byte {
	u16 := func(v uint16) []byte { return []byte{byte(v >> 8), byte(v)} }
	var body []byte
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	body = append(body, u16(0xc030)...) // chosen cipher
	body = append(body, 0x00)           // compression
	var ext []byte
	ext = append(ext, u16(0x002b)...)
	ext = append(ext, 0x00, 0x02, 0x03, 0x04) // supported_versions TLS1.3
	ext = append(ext, u16(0x0033)...)
	ext = append(ext, 0x00, 0x02, 0x00, 0x1d)
	body = append(body, u16(uint16(len(ext)))...)
	body = append(body, ext...)
	hs := append([]byte{0x02, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 0x03, 0x03, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

func tcpPacket(src, dst string, sport, dport uint16, payload []byte) []byte {
	eth := make([]byte, 14)
	eth[12], eth[13] = 0x08, 0x00
	ipLen := 20 + 20 + len(payload)
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(ipLen))
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:16], net.ParseIP(src).To4())
	copy(ip[16:20], net.ParseIP(dst).To4())
	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:], sport)
	binary.BigEndian.PutUint16(tcp[2:], dport)
	tcp[12] = 0x50
	tcp[13] = 0x18
	out := append(eth, ip...)
	out = append(out, tcp...)
	return append(out, payload...)
}
