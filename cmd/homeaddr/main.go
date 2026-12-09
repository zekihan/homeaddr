// Command homeaddr writes the home network's public address to the places
// that must follow it. One run detects the address and reconciles every sink;
// any failure exits non-zero and leaves the sinks as they were.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/zekihan/homeaddr/internal/detect"
	"github.com/zekihan/homeaddr/internal/ocinsg"
)

var version = "dev"

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(logger, os.Args[1:]); err != nil {
		logger.Error("Run failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
}

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func run(logger *slog.Logger, args []string) error {
	flags := flag.NewFlagSet("homeaddr", flag.ContinueOnError)
	sources := flags.String(
		"sources",
		env("HOMEADDR_SOURCES", strings.Join(detect.DefaultSources, ",")),
		"comma-separated address sources that must agree",
	)
	nsg := flags.String(
		"oci-nsg-id",
		os.Getenv("HOMEADDR_OCI_NSG_ID"),
		"OCI network security group OCID",
	)
	port := flags.Int("oci-port", 22, "TCP port the OCI rule opens")
	keyFile := flags.String(
		"oci-private-key-file",
		os.Getenv("OCI_PRIVATE_KEY_FILE"),
		"OCI API signing key",
	)
	dryRun := flags.Bool(
		"dry-run",
		false,
		"detect the address and read the sinks without changing them",
	)
	showVersion := flags.Bool("version", false, "print the version")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		fmt.Println(version)
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	client := &http.Client{Timeout: 15 * time.Second}

	addr, err := detect.IPv4(ctx, client, strings.Split(*sources, ","))
	if err != nil {
		return fmt.Errorf("detect: %w", err)
	}
	logger.Info(
		"Address detected",
		slog.String("ipv4", addr.String()),
		slog.String("version", version),
	)

	key, err := os.ReadFile(*keyFile)
	if err != nil {
		return fmt.Errorf("read OCI key: %w", err)
	}
	group, err := ocinsg.NewGroup(ocinsg.Credentials{
		Tenancy:     os.Getenv("OCI_TENANCY"),
		User:        os.Getenv("OCI_USER"),
		Fingerprint: os.Getenv("OCI_FINGERPRINT"),
		Region:      os.Getenv("OCI_REGION"),
		PrivateKey:  string(key),
	}, *nsg)
	if err != nil {
		return fmt.Errorf("oci-nsg: %w", err)
	}
	want := ocinsg.Desired(addr, *port, "homeaddr")
	if *dryRun {
		rules, err := group.List(ctx)
		if err != nil {
			return fmt.Errorf("oci-nsg: %w", err)
		}
		current := make([]string, 0, len(rules))
		for _, rule := range rules {
			current = append(current, rule.Source)
		}
		logger.Info(
			"Dry run",
			slog.String("sink", "oci-nsg"),
			slog.String("want", want.Source),
			slog.Any("current", current),
		)
		return nil
	}
	changed, err := ocinsg.Reconcile(ctx, group, want)
	if err != nil {
		return fmt.Errorf("oci-nsg: %w", err)
	}
	logger.Info(
		"Sink in sync",
		slog.String("sink", "oci-nsg"),
		slog.String("source", want.Source),
		slog.Bool("changed", changed),
	)
	return nil
}
