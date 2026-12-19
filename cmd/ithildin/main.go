package main

import (
	"os"

	"github.com/eruallhigh/ithildin/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
