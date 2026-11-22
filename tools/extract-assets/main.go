// Extracts go-bindata-embedded eBPF objects from a copied probe.go, WITHOUT
// building or running the host project. Pair this with the project's probe.go
// (copied in beside it, package flipped to `main`) — see extract.sh.
//
// Asset names to extract are passed as args, e.g. "/main.o" "/bootstrap.o".
// Files are written (basename) into the current directory.
package main

import (
	"fmt"
	"os"
	"path/filepath"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: extract <asset-name> [asset-name...]")
		os.Exit(2)
	}
	for _, name := range os.Args[1:] {
		b, err := Asset(name) // Asset() comes from the copied probe.go
		if err != nil {
			fmt.Fprintln(os.Stderr, "ERR", name, err)
			os.Exit(1)
		}
		out := filepath.Base(name)
		if err := os.WriteFile(out, b, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "ERR write", out, err)
			os.Exit(1)
		}
		fmt.Printf("extracted %s -> %s (%d bytes)\n", name, out, len(b))
	}
}
