// Command spike is the throwaway P0.6 Envoy egress prototype's Go half.
//
//	spike gen DIR       write every key and certificate the spike uses
//	spike extproc       the toy policy ext_proc (gRPC on :50051)
//	spike minter        the toy SDS certificate minter (delta gRPC on :50052)
//	spike upstream      the test origins (HTTPS :443, HTTP :80, TLS passthrough :8443)
//	spike client        the test driver, playing the node Tunnel
package main

import (
	"log"
	"os"
)

func main() {
	log.SetFlags(log.Ltime | log.Lmicroseconds)
	if len(os.Args) < 2 {
		log.Fatal("usage: spike gen|extproc|minter|upstream|client")
	}
	args := os.Args[2:]
	switch os.Args[1] {
	case "gen":
		gen(args)
	case "extproc":
		runExtProc(args)
	case "minter":
		runMinter(args)
	case "upstream":
		runUpstream(args)
	case "client":
		runClient(args)
	default:
		log.Fatalf("unknown command %q", os.Args[1])
	}
}
