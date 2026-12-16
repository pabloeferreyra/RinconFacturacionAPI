package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/fiscal/mklifecycle"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("mk-generate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	file := fs.String("file", "", "destination file outside /run/secrets")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments")
	}
	path := strings.TrimSpace(*file)
	if path == "" {
		return fmt.Errorf("destination file is required (-file)")
	}
	if err := mklifecycle.GenerateFile(path); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "MK file generated: %s\n", path)
	return nil
}
