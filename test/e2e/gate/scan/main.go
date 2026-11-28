// Command scan is the phase 1 gate suite's secret scanner
// (test/e2e/gate_test.go, package test/e2e/gate/gatescan). Linux only, run
// as root.
//
//	scan scan [-fs ROOT -exclude P,...] [-procs | -pids PID,...] [-no-env] < needles.json > report.json
//	    Scans files under ROOT, and the environment, command line and memory
//	    of every process (or of PIDs), for the needles on stdin and for
//	    anything shaped like a certificate, private key or JWT. Its own
//	    process is never scanned.
//	scan extract -pid PID -uri-prefix spiffe://... > held.json
//	    Finds the certificates whose URI SAN starts with the prefix in the
//	    memory of PID, and their private keys (test side only: run on the
//	    node against boxe-node; the output holds key material).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/samueltorres/boxe/test/e2e/gate/gatescan"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: scan scan|extract ...")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "scan":
		err = scan(os.Args[2:])
	case "extract":
		err = extract(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func scan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	root := fs.String("fs", "", "file tree to scan")
	exclude := fs.String("exclude", "/proc,/sys,/dev", "comma-separated paths not to walk")
	procs := fs.Bool("procs", false, "scan every process")
	pidList := fs.String("pids", "", "comma-separated PIDs to scan (instead of -procs)")
	noEnv := fs.Bool("no-env", false, "skip environments and command lines")
	_ = fs.Parse(args)

	var needles []gatescan.Needle
	if err := json.NewDecoder(os.Stdin).Decode(&needles); err != nil {
		return fmt.Errorf("reading needles: %w", err)
	}
	e := gatescan.NewEngine(needles)
	p := gatescan.NewPool(e)
	if *root != "" {
		var ex []string
		if *exclude != "" {
			ex = strings.Split(*exclude, ",")
		}
		self, _ := os.Executable()
		p.Files(*root, append(ex, self))
	}
	self := map[int]bool{os.Getpid(): true}
	switch {
	case *pidList != "":
		var pids []int
		for _, s := range strings.Split(*pidList, ",") {
			n, err := strconv.Atoi(s)
			if err != nil {
				return err
			}
			pids = append(pids, n)
		}
		p.Procs(pids, self, !*noEnv)
	case *procs:
		p.Procs(nil, self, !*noEnv)
	}
	p.Close()
	return json.NewEncoder(os.Stdout).Encode(e.Report())
}

func extract(args []string) error {
	fs := flag.NewFlagSet("extract", flag.ExitOnError)
	pid := fs.Int("pid", 0, "process")
	prefix := fs.String("uri-prefix", "", "URI SAN prefix")
	_ = fs.Parse(args)
	h, err := gatescan.Extract(*pid, *prefix)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(h)
}
