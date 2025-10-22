package utils

import (
	"fmt"
	"os"

	"github.com/akamensky/argparse"
)

// CmdArgs holds parsed CLI arguments.
type CmdArgs struct {
	File string
}

// ParseArgs parses command-line arguments for the DMARC report reader.
// It expects -f / --file specifying the report file (xml/zip/gz).
func ParseArgs() *CmdArgs {
	parser := argparse.NewParser("dmarc_report_reader", "Parses and inspects DMARC aggregate reports")
	file := parser.String("f", "file", &argparse.Options{
		Help:     "Path to DMARC report file (.xml, .zip, or .gz)",
		Required: true,
	})

	if err := parser.Parse(os.Args); err != nil {
		fmt.Print(parser.Usage(err))
		os.Exit(1)
	}

	return &CmdArgs{
		File: *file,
	}

}
