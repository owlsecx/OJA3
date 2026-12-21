package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ═══════════════════════════════════════════════════════════════
// CONFIG & HISTORY
// ═══════════════════════════════════════════════════════════════

var (
	homeDir     = userHome()
	configFile  = filepath.Join(homeDir, "."+strings.ToLower(appName)+".json")
	historyFile = filepath.Join(homeDir, "."+strings.ToLower(appName)+"_history.json")
	CFG         = defaultConfig()
)

func userHome() string {
	if h, err := os.UserHomeDir(); err == nil {
		return h
	}
	return "."
}

func loadConfig() {
	CFG = defaultConfig()
	if data, err := os.ReadFile(configFile); err == nil {
		_ = json.Unmarshal(data, &CFG)
	}
	CFG.sanitize()
	if CFG.MaxHistory < 10 {
		CFG.MaxHistory = 500
	}
	if strings.TrimSpace(CFG.SaveDir) == "" {
		CFG.SaveDir = filepath.Join(homeDir, "Documents")
	}
}

func saveConfig() error {
	data, _ := json.MarshalIndent(CFG, "", "  ")
	return os.WriteFile(configFile, data, 0o600)
}

type HistoryEntry struct {
	Timestamp string `json:"timestamp"`
	Operation string `json:"operation"`
	Target    string `json:"target"`
	Result    string `json:"result"`
}

func readHistory() []HistoryEntry {
	var h []HistoryEntry
	if data, err := os.ReadFile(historyFile); err == nil {
		_ = json.Unmarshal(data, &h)
	}
	return h
}

func logResult(op, target, result string) {
	h := append(readHistory(), HistoryEntry{Timestamp: stamp(), Operation: op,
		Target: trunc(stripANSI(target), 200), Result: trunc(stripANSI(result), 200)})
	if len(h) > CFG.MaxHistory {
		h = h[len(h)-CFG.MaxHistory:]
	}
	if data, err := json.MarshalIndent(h, "", "  "); err == nil {
		_ = os.WriteFile(historyFile, data, 0o600)
	}
}

func showHistory(ctx context.Context) {
	printHeader("Operation History")
	h := readHistory()
	if len(h) == 0 {
		infoMsg("History is empty.")
		return
	}
	fmt.Println()
	f := strings.ToLower(ask("Filter by keyword (Enter to skip)"))
	if f != "" {
		var out []HistoryEntry
		for _, e := range h {
			if strings.Contains(strings.ToLower(e.Operation+" "+e.Target+" "+e.Result), f) {
				out = append(out, e)
			}
		}
		h = out
	}
	if len(h) == 0 {
		warnMsg("No matching records.")
		return
	}
	section(fmt.Sprintf("Records — %d total (last 40 shown)", len(h)))
	start := max(0, len(h)-40)
	var rows [][]string
	for i, e := range h[start:] {
		rows = append(rows, []string{strconv.Itoa(i + 1), e.Timestamp, trunc(e.Operation, 22), trunc(e.Target, 24), trunc(e.Result, 24)})
	}
	table([]string{"#", "Timestamp", "Operation", "Target", "Result"}, rows, []string{cDim, cWhite, cCyan, cDim, cGreen})
	fmt.Println()
	fmt.Print(color("  [»] Clear history? [y/N]: ", cRed))
	if strings.ToLower(strings.TrimSpace(readLine(ctx))) == "y" {
		if err := os.WriteFile(historyFile, []byte("[]"), 0o600); err != nil {
			errMsg("Could not clear: " + err.Error())
		} else {
			okMsg("History cleared.")
		}
	}
}
