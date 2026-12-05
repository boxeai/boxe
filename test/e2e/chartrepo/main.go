// Command chartrepo serves a directory over plain HTTP: the Helm chart
// repository (index.yaml and the packaged charts) that Flux and Argo CD
// install boxe from in the GitOps end-to-end test (test/e2e/gitops_test.go).
//
//	chartrepo [--dir /charts] [--listen :8080]
package main

import (
	"flag"
	"log"
	"net/http"
	"time"
)

func main() {
	dir := flag.String("dir", "/charts", "the directory to serve")
	listen := flag.String("listen", ":8080", "the address to listen on")
	flag.Parse()
	srv := &http.Server{
		Addr:              *listen,
		Handler:           http.FileServer(http.Dir(*dir)),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("serving %s on %s", *dir, *listen)
	log.Fatal(srv.ListenAndServe())
}
