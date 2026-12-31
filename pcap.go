package main

import (
	"cmp"
	"encoding/binary"
	"errors"
	"net"
	"slices"
	"strconv"
)

// ═══════════════════════════════════════════════════════════════
// CAPTURE READER — pcap and pcapng (self-contained)
// ═══════════════════════════════════════════════════════════════

type packet struct {
	src, dst string
	sport    uint16
	dport    uint16
	seq      uint32
	syn      bool
	payload  []byte
}

func (p packet) flow() string {
	return net.JoinHostPort(p.src, strconv.Itoa(int(p.sport))) + " → " + net.JoinHostPort(p.dst, strconv.Itoa(int(p.dport)))
}

// readCapture returns the TCP packets and the link types of a pcap or pcapng file.
func readCapture(data []byte) ([]packet, []uint32, error) {
	if len(data) >= 12 && binary.BigEndian.Uint32(data) == 0x0a0d0d0a {
		return readPcapng(data)
	}
	return readPcap(data)
}

func readPcap(data []byte) ([]packet, []uint32, error) {
	if len(data) < 24 {
		return nil, nil, errors.New("file too short for a pcap header")
	}
	var bo binary.ByteOrder
	switch binary.LittleEndian.Uint32(data) {
	case 0xa1b2c3d4, 0xa1b23c4d:
		bo = binary.LittleEndian
	case 0xd4c3b2a1, 0x4d3cb2a1:
		bo = binary.BigEndian
	default:
		return nil, nil, errors.New("not a pcap or pcapng file (bad magic number)")
	}
	linkType := bo.Uint32(data[20:24]) & 0x0fffffff // the upper bits hold the FCS length
	var pkts []packet
	pos := 24
	for pos+16 <= len(data) {
		caplen := int(bo.Uint32(data[pos+8 : pos+12]))
		pos += 16
		if caplen > len(data)-pos {
			break
		}
		if p, ok := decodeFrame(data[pos:pos+caplen], linkType); ok {
			pkts = append(pkts, p)
		}
		pos += caplen
	}
	return pkts, []uint32{linkType}, nil
}

func readPcapng(data []byte) ([]packet, []uint32, error) {
	var (
		bo     binary.ByteOrder
		ifaces []uint32 // link type of every interface in this section
		snap   []uint32
		links  []uint32
		pkts   []packet
	)
	for pos := 0; pos+12 <= len(data); {
		if binary.BigEndian.Uint32(data[pos:]) == 0x0a0d0d0a { // new section
			switch binary.LittleEndian.Uint32(data[pos+8:]) {
			case 0x1a2b3c4d:
				bo = binary.LittleEndian
			case 0x4d3c2b1a:
				bo = binary.BigEndian
			default:
				return nil, nil, errors.New("damaged pcapng file (bad byte-order mark)")
			}
			ifaces, snap = nil, nil
		}
		kind, size := bo.Uint32(data[pos:]), int(bo.Uint32(data[pos+4:]))
		if size < 12 || size%4 != 0 || size > len(data)-pos {
			break // cut off or damaged: keep what was read
		}
		b := data[pos+8 : pos+size-4]
		pos += size
		var iface, caplen, head int
		switch {
		case kind == 1 && len(b) >= 8: // interface description
			lt := uint32(bo.Uint16(b))
			ifaces, snap = append(ifaces, lt), append(snap, bo.Uint32(b[4:]))
			if !slices.Contains(links, lt) {
				links = append(links, lt)
			}
			continue
		case kind == 6 && len(b) >= 20: // enhanced packet
			iface, caplen, head = int(bo.Uint32(b)), int(bo.Uint32(b[12:])), 20
		case kind == 2 && len(b) >= 20: // packet (old)
			iface, caplen, head = int(bo.Uint16(b)), int(bo.Uint32(b[12:])), 20
		case kind == 3 && len(b) >= 4 && len(snap) > 0: // simple packet
			caplen, head = int(bo.Uint32(b)), 4
			if snap[0] > 0 {
				caplen = min(caplen, int(snap[0]))
			}
			caplen = min(caplen, len(b)-4)
		default:
			continue
		}
		if iface >= len(ifaces) || caplen > len(b)-head {
			continue
		}
		if p, ok := decodeFrame(b[head:head+caplen], ifaces[iface]); ok {
			pkts = append(pkts, p)
		}
	}
	return pkts, links, nil
}

func decodeFrame(frame []byte, linkType uint32) (packet, bool) {
	skip := 0
	switch linkType {
	case 1: // Ethernet
		if len(frame) < 14 {
			return packet{}, false
		}
		et := binary.BigEndian.Uint16(frame[12:14])
		skip = 14
		for (et == 0x8100 || et == 0x88a8 || et == 0x9100) && len(frame) >= skip+4 { // VLAN
			et = binary.BigEndian.Uint16(frame[skip+2 : skip+4])
			skip += 4
		}
		if et != 0x0800 && et != 0x86dd {
			return packet{}, false
		}
	case 0, 108: // BSD loopback
		skip = 4
	case 12, 14, 101, 228, 229: // raw IP
	case 113: // Linux SLL
		skip = 16
	case 276: // Linux SLL2
		skip = 20
	default:
		return packet{}, false
	}
	if len(frame) <= skip {
		return packet{}, false
	}
	switch l3 := frame[skip:]; l3[0] >> 4 {
	case 4:
		return decodeIPv4TCP(l3)
	case 6:
		return decodeIPv6TCP(l3)
	}
	return packet{}, false
}

func decodeIPv4TCP(b []byte) (packet, bool) {
	if len(b) < 20 {
		return packet{}, false
	}
	ihl := int(b[0]&0x0f) * 4
	fragment := binary.BigEndian.Uint16(b[6:8])&0x1fff != 0
	if ihl < 20 || b[9] != 6 || fragment || len(b) < ihl+20 { // TCP
		return packet{}, false
	}
	total := int(binary.BigEndian.Uint16(b[2:4]))
	if total > len(b) || total < ihl {
		total = len(b)
	}
	return decodeTCP(net.IP(b[12:16]).String(), net.IP(b[16:20]).String(), b[ihl:total])
}

func decodeIPv6TCP(b []byte) (packet, bool) {
	if len(b) < 40 {
		return packet{}, false
	}
	src, dst := net.IP(b[8:24]).String(), net.IP(b[24:40]).String()
	next, rest := b[6], b[40:]
	if n := int(binary.BigEndian.Uint16(b[4:6])); n > 0 && n < len(rest) {
		rest = rest[:n]
	}
	for next != 6 { // extension headers in front of TCP
		if len(rest) < 8 {
			return packet{}, false
		}
		size := 0
		switch next {
		case 0, 43, 60:
			size = (int(rest[1]) + 1) * 8
		case 51:
			size = (int(rest[1]) + 2) * 4
		case 44:
			if binary.BigEndian.Uint16(rest[2:4])&0xfff8 != 0 {
				return packet{}, false
			}
			size = 8
		default:
			return packet{}, false
		}
		if size > len(rest) {
			return packet{}, false
		}
		next, rest = rest[0], rest[size:]
	}
	return decodeTCP(src, dst, rest)
}

func decodeTCP(src, dst string, tcp []byte) (packet, bool) {
	if len(tcp) < 20 {
		return packet{}, false
	}
	dataOff := int(tcp[12]>>4) * 4
	if dataOff < 20 || dataOff > len(tcp) {
		return packet{}, false
	}
	return packet{src: src, dst: dst, sport: binary.BigEndian.Uint16(tcp[0:2]), dport: binary.BigEndian.Uint16(tcp[2:4]),
		seq: binary.BigEndian.Uint32(tcp[4:8]), syn: tcp[13]&0x02 != 0, payload: tcp[dataOff:]}, true
}

// ── hellos spread over several packets ──────────────────────────

type segment struct {
	seq  uint32
	data []byte
}

// stream follows one direction of a TCP connection.
type stream struct {
	recent  []segment // last packets, some may have arrived early
	waiting bool      // a hello has started and is not complete yet
	start   uint32    // sequence number where that hello starts
	done    []uint32  // hellos already reported: retransmissions do not count
}

const (
	keepSegments = 64
	maxHello     = 1 << 18
)

// join returns the bytes from start on, without gaps.
func (s *stream) join() []byte {
	parts := slices.Clone(s.recent)
	slices.SortStableFunc(parts, func(a, b segment) int { return cmp.Compare(int32(a.seq-s.start), int32(b.seq-s.start)) })
	var out []byte
	for _, p := range parts {
		from := len(out) - int(int32(p.seq-s.start))
		if from < 0 {
			break
		}
		if from < len(p.data) {
			out = append(out, p.data[from:]...)
		}
	}
	return out
}

// encrypted tells an encrypted handshake record, whose first byte is random,
// from a hello: that one is shorter than 64 KiB and names a 3.x version.
func encrypted(b []byte) bool {
	return len(b) > 6 && b[6] != 0 || len(b) > 9 && b[9] != 3
}

type hello struct {
	pkt  packet
	kind byte
	body []byte
}

// findHellos returns every complete ClientHello and ServerHello and the number
// of hellos the capture holds only in part.
func findHellos(pkts []packet) ([]hello, int) {
	streams := map[string]*stream{}
	var found []hello
	cut := 0
	for _, p := range pkts {
		key := p.flow()
		s := streams[key]
		if s == nil || p.syn {
			if s != nil && s.waiting {
				cut++
			}
			s = &stream{}
			streams[key] = s
		}
		if len(p.payload) == 0 {
			continue
		}
		s.recent = append(s.recent, segment{p.seq, p.payload})
		if len(s.recent) > keepSegments {
			s.recent = s.recent[1:]
		}
		if !s.waiting {
			ht, _, _, err := handshakeMessage(p.payload)
			if err != nil || ht != 1 && ht != 2 && len(p.payload) > 5 || encrypted(p.payload) || slices.Contains(s.done, p.seq) {
				continue
			}
			s.waiting, s.start = true, p.seq
		}
		data := s.join()
		ht, body, complete, err := handshakeMessage(data)
		switch {
		case err != nil || complete && ht != 1 && ht != 2:
			s.waiting = false
		case complete:
			found = append(found, hello{p, ht, body})
			s.waiting, s.done = false, append(s.done, s.start)
		case len(data) > maxHello:
			s.waiting = false
			cut++
		}
	}
	for _, s := range streams {
		if s.waiting {
			cut++
		}
	}
	return found, cut
}
