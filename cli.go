package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

// ═══════════════════════════════════════════════════════════════
// CLI MODE
// ═══════════════════════════════════════════════════════════════

func cliUsage() {
	u := cliUsageWriter{}
	u.Title()
	u.P("Usage: OJA3 [ACTION] [OPTIONS]        (no arguments = interactive menu)")
	u.H("Actions")
	u.F("--pcap FILE", "Fingerprint every TLS hello in a pcap or pcapng capture")
	u.F("--hex STRING", "Decode a ClientHello/ServerHello hex")
	u.F("--live HOST[:PORT]", "Fingerprint a server's ServerHello (JA3S)")
	u.F("--compare A B", "Compare two fingerprints, or two captures: what is new in B")
	u.F("--demo FILE", "Write a sample pcap")
	u.H("Options")
	u.F("--blocklist FILE", "JA3 blocklist (abuse.ch CSV or MD5 list)")
	u.F("--sni NAME", "SNI to send in --live (default: the host)")
	u.F("--timeout SEC", "Network timeout for --live")
	u.H("Output")
	u.F("--json", "Print the report as JSON")
	u.F("--save FILE", "Save as .txt .html .json .md .csv .sarif")
	u.F("--no-color", "Disable ANSI colours")
	u.F("--version", "Show version")
	u.P("")
	u.P("Exit status for --pcap/--live: 0 = clean, 3 = HIGH/CRITICAL findings.")
	u.P("Exit status for --compare: 0 = identical / nothing new, 1 = different / new fingerprints.")
}

func isFile(p string) bool {
	st, err := os.Stat(cleanPath(p))
	return err == nil && !st.IsDir()
}

func cliMain(args []string) int {
	fs := flag.NewFlagSet(appName, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		pcap, hexS, live, demo, blocklist, sni, saveFile string
		compare                                          bool
		jsonOut, noCol, version, help                    bool
		timeout                                          int
	)
	fs.StringVar(&pcap, "pcap", "", "")
	fs.StringVar(&hexS, "hex", "", "")
	fs.StringVar(&live, "live", "", "")
	fs.BoolVar(&compare, "compare", false, "")
	fs.StringVar(&demo, "demo", "", "")
	fs.StringVar(&blocklist, "blocklist", "", "")
	fs.StringVar(&sni, "sni", "", "")
	fs.IntVar(&timeout, "timeout", 0, "")
	fs.BoolVar(&jsonOut, "json", false, "")
	fs.StringVar(&saveFile, "save", "", "")
	fs.BoolVar(&noCol, "no-color", false, "")
	fs.BoolVar(&version, "version", false, "")
	fs.BoolVar(&help, "help", false, "")
	fs.BoolVar(&help, "h", false, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			cliUsage()
			return 0
		}
		return cliFail(err.Error())
	}
	if noCol || jsonOut {
		noColor = true
	}
	if help {
		cliUsage()
		return 0
	}
	if version {
		fmt.Println(appName, appVersion)
		return 0
	}
	if timeout > 0 {
		CFG.Timeout = timeout
	}
	var bl map[string]blockEntry
	if blocklist != "" {
		bl, err = loadBlocklist(cleanPath(blocklist))
		if err != nil {
			return cliFail(err.Error())
		}
	} else if CFG.Blocklist != "" {
		if bl, err = loadBlocklist(CFG.Blocklist); err != nil {
			fmt.Fprintln(os.Stderr, color("[!] ", cOrange)+"no blocklist check: "+err.Error())
		}
	}
	strongExit := func(r *Report, err error) int {
		code := cliFinish(r, err, jsonOut, saveFile)
		if code == 0 && r != nil {
			for _, f := range r.Findings {
				if sevRank(f.Severity) >= 4 {
					return 3
				}
			}
		}
		return code
	}
	switch {
	case demo != "":
		if err := os.WriteFile(cleanPath(demo), demoPcap(), 0o644); err != nil {
			return cliFinish(nil, err, jsonOut, "")
		}
		r := newReport("Generate Demo", demo)
		r.AddHL("Written", demo)
		return cliFinish(r, nil, jsonOut, saveFile)
	case compare:
		if len(pos) < 2 {
			return cliFail("--compare needs two fingerprints or two captures")
		}
		if isFile(pos[0]) || isFile(pos[1]) {
			r, err := runCompareCaptures(cleanPath(pos[0]), cleanPath(pos[1]), bl)
			return cliFinish(r, err, jsonOut, saveFile)
		}
		return cliFinish(runCompare(pos[0], pos[1]), nil, jsonOut, saveFile)
	case pcap != "":
		r, err := runPcap(cleanPath(pcap), bl)
		return strongExit(r, err)
	case hexS != "":
		r, err := runHex(hexS, bl)
		return strongExit(r, err)
	case live != "":
		installSignals()
		ctx := beginOp()
		defer endOp()
		r, err := runLive(ctx, live, sni, bl)
		return strongExit(r, err)
	default:
		if len(pos) > 0 {
			r, err := runPcap(cleanPath(pos[0]), bl)
			return strongExit(r, err)
		}
		return cliFail("no action selected")
	}
}
