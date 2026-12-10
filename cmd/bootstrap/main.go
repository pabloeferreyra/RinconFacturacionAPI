package main

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/admin"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/config"
	"github.com/pabloeferreyra/RinconFacturacionAPI/internal/database"

	"golang.org/x/term"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] != "bootstrap" {
		fmt.Fprintln(os.Stderr, "usage: bootstrap")
		os.Exit(2)
	}
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ctx := context.Background()
	db, err := database.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer db.Close()

	username := strings.TrimSpace(os.Getenv("BOOTSTRAP_OPERATOR_USERNAME"))
	password := os.Getenv("BOOTSTRAP_OPERATOR_PASSWORD")
	if username == "" {
		fmt.Print("username: ")
		reader := bufio.NewReader(os.Stdin)
		line, _ := reader.ReadString('\n')
		username = strings.TrimSpace(line)
	}
	if password == "" {
		if term.IsTerminal(int(os.Stdin.Fd())) {
			fmt.Print("password: ")
			secret, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Println()
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			password = string(secret)
		} else {
			reader := bufio.NewReader(os.Stdin)
			line, _ := reader.ReadString('\n')
			password = strings.TrimRight(line, "\r\n")
		}
	}
	svc := admin.NewOperatorService(db)
	if err := svc.Bootstrap(ctx, username, password); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("bootstrap completed")
}
