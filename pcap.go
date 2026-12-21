package main

import (
	"encoding/binary"
	"errors"
	"net"
)

// ═══════════════════════════════════════════════════════════════
// PCAP READER (self-contained)
// ═══════════════════════════════════════════════════════════════

type packet struct {
	src, dst string
	sport    uint16
	dport    uint16
	payload  []byte
}

func readPcap(data []byte) ([]packet, uint32, error) {
	if len(data) < 24 {
		return nil, 0, errors.New("file too short for a pcap header")
	}
	var bo binary.ByteOrder
	magic := binary.LittleEndian.Uint32(data)
	switch magic {
	case 0xa1b2c3d4, 0xa1b23c4d:
		bo = binary.LittleEndian
	case 0xd4c3b2a1, 0x4d3cb2a1:
		bo = binary.BigEndian
	default:
		if binary.BigEndian.Uint32(data) == 0x0a0d0d0a {
			return nil, 0, errors.New("pcapng format is not supported — convert with: tshark -F pcap -r in.pcapng -w out.pcap")
		}
		return nil, 0, errors.New("not a pcap file (bad magic number)")
	}
	linkType := bo.Uint32(data[20:24])
	var pkts []packet
	pos := 24
	for pos+16 <= len(data) {
		caplen := int(bo.Uint32(data[pos+8 : pos+12]))
		pos += 16
		if caplen <= 0 || pos+caplen > len(data) {
			break
		}
		frame := data[pos : pos+caplen]
		pos += caplen
		if p, ok := decodeFrame(frame, linkType); ok {
			pkts = append(pkts, p)
		}
	}
	return pkts, linkType, nil
}

func decodeFrame(frame []byte, linkType uint32) (packet, bool) {
	var l3 []byte
	switch linkType {
	case 1: // Ethernet
		if len(frame) < 14 {
			return packet{}, false
		}
		et := binary.BigEndian.Uint16(frame[12:14])
		off := 14
		for et == 0x8100 && len(frame) >= off+4 { // VLAN
			et = binary.BigEndian.Uint16(frame[off+2 : off+4])
			off += 4
		}
		if et != 0x0800 {
			return packet{}, false
		}
		l3 = frame[off:]
	case 101: // raw IP
		l3 = frame
	case 113: // Linux SLL
		if len(frame) < 16 || binary.BigEndian.Uint16(frame[14:16]) != 0x0800 {
			return packet{}, false
		}
		l3 = frame[16:]
	case 276: // Linux SLL2
		if len(frame) < 20 {
			return packet{}, false
		}
		l3 = frame[20:]
	default:
		return packet{}, false
	}
	return decodeIPv4TCP(l3)
}

func decodeIPv4TCP(b []byte) (packet, bool) {
	if len(b) < 20 || b[0]>>4 != 4 {
		return packet{}, false
	}
	ihl := int(b[0]&0x0f) * 4
	if b[9] != 6 || len(b) < ihl+20 { // TCP
		return packet{}, false
	}
	src := net.IP(b[12:16]).String()
	dst := net.IP(b[16:20]).String()
	total := int(binary.BigEndian.Uint16(b[2:4]))
	if total > len(b) || total < ihl {
		total = len(b)
	}
	tcp := b[ihl:total]
	if len(tcp) < 20 {
		return packet{}, false
	}
	sport := binary.BigEndian.Uint16(tcp[0:2])
	dport := binary.BigEndian.Uint16(tcp[2:4])
	dataOff := int(tcp[12]>>4) * 4
	if dataOff < 20 || dataOff > len(tcp) {
		return packet{}, false
	}
	return packet{src: src, dst: dst, sport: sport, dport: dport, payload: tcp[dataOff:]}, true
}
