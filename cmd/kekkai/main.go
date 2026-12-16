package main

import (
	"fmt"
	"os"

	_ "github.com/sekai-labs/kekkai"
	"github.com/sekai-labs/kekkai/internal/adapter/inbound/cli"
)

func main() {
	if err := cli.Run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "kekkai: %v\n", err)
		os.Exit(1)
	}
}
