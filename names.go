package main

import (
	"fmt"
)

// ═══════════════════════════════════════════════════════════════
// NAME TABLES
// ═══════════════════════════════════════════════════════════════

func tlsVersionName(v uint16) string {
	if n, ok := map[uint16]string{0x0304: "TLS 1.3", 0x0303: "TLS 1.2", 0x0302: "TLS 1.1", 0x0301: "TLS 1.0", 0x0300: "SSL 3.0"}[v]; ok {
		return n
	}
	return fmt.Sprintf("0x%04x", v)
}

var cipherNames = map[uint16]string{
	0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
	0x1304: "TLS_AES_128_CCM_SHA256", 0x1305: "TLS_AES_128_CCM_8_SHA256",
	0xc02b: "ECDHE-ECDSA-AES128-GCM-SHA256", 0xc02c: "ECDHE-ECDSA-AES256-GCM-SHA384",
	0xc02f: "ECDHE-RSA-AES128-GCM-SHA256", 0xc030: "ECDHE-RSA-AES256-GCM-SHA384",
	0xcca8: "ECDHE-RSA-CHACHA20-POLY1305", 0xcca9: "ECDHE-ECDSA-CHACHA20-POLY1305",
	0xc013: "ECDHE-RSA-AES128-SHA", 0xc014: "ECDHE-RSA-AES256-SHA", 0xc009: "ECDHE-ECDSA-AES128-SHA",
	0xc00a: "ECDHE-ECDSA-AES256-SHA", 0x009c: "AES128-GCM-SHA256", 0x009d: "AES256-GCM-SHA384",
	0x002f: "AES128-SHA", 0x0035: "AES256-SHA", 0x000a: "DES-CBC3-SHA", 0x003c: "AES128-SHA256",
	0x003d: "AES256-SHA256", 0x0005: "RC4-SHA", 0x0004: "RC4-MD5", 0x00ff: "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
}

var extNames = map[uint16]string{
	0x0000: "server_name", 0x0005: "status_request", 0x000a: "supported_groups", 0x000b: "ec_point_formats",
	0x000d: "signature_algorithms", 0x0010: "alpn", 0x0012: "signed_certificate_timestamp",
	0x0015: "padding", 0x0016: "encrypt_then_mac", 0x0017: "extended_master_secret", 0x001b: "compress_certificate",
	0x0023: "session_ticket", 0x002b: "supported_versions", 0x002d: "psk_key_exchange_modes",
	0x0033: "key_share", 0x0031: "post_handshake_auth", 0xff01: "renegotiation_info", 0x4469: "application_settings",
	0x0029: "pre_shared_key", 0x001c: "record_size_limit",
}

var weakCiphers = map[uint16]string{
	0x0004: "RC4-MD5 (RC4 + MD5)", 0x0005: "RC4-SHA (RC4)", 0x000a: "3DES (SWEET32)",
	0x002f: "AES128-SHA (CBC, no PFS)", 0x0035: "AES256-SHA (CBC, no PFS)",
}

func cipherName(v uint16) string {
	if isGREASE(v) {
		return "GREASE"
	}
	if n, ok := cipherNames[v]; ok {
		return n
	}
	return fmt.Sprintf("0x%04x", v)
}
func extName(v uint16) string {
	if isGREASE(v) {
		return "GREASE"
	}
	if n, ok := extNames[v]; ok {
		return n
	}
	return fmt.Sprintf("0x%04x", v)
}
