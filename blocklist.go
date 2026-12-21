package main

import (
	"bufio"
	"errors"
	"os"
	"regexp"
	"strings"
)

// ═══════════════════════════════════════════════════════════════
// BLOCKLIST
// ═══════════════════════════════════════════════════════════════

type blockEntry struct{ desc string }

func loadBlocklist(path string) (map[string]blockEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]blockEntry{}
	sc := bufio.NewScanner(f)
	md5re := regexp.MustCompile(`\b[0-9a-fA-F]{32}\b`)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		h := md5re.FindString(line)
		if h == "" {
			continue
		}
		desc := ""
		// abuse.ch SSLBL CSV: ja3_md5,firstseen,lastseen,listingreason  OR  md5,name
		parts := strings.Split(line, ",")
		if len(parts) >= 2 {
			desc = strings.Trim(parts[len(parts)-1], `" `)
		}
		out[strings.ToLower(h)] = blockEntry{desc: desc}
	}
	if len(out) == 0 {
		return nil, errors.New("no JA3 MD5 hashes found in the blocklist")
	}
	return out, sc.Err()
}
