package main

import (
	"os"

	"github.com/AbdAlrahmanAlQaroot/mcp-inventory/internal/cli"
)

var version = "0.1.0"

func main() {
	os.Exit(cli.Run(os.Args[1:], version, os.Stdout, os.Stderr))
}
