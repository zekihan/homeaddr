// Command homeaddr writes the home network's public address to the places
// that must follow it. One run detects each address family and reconciles
// that family's sinks. The families fail independently. Any failure exits
// non-zero and the next run retries from the current state.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/zekihan/homeaddr/internal/cloudflare"
	"github.com/zekihan/homeaddr/internal/detect"
	"github.com/zekihan/homeaddr/internal/notify"
	"github.com/zekihan/homeaddr/internal/ocinsg"
)

var version = "dev"

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(logger, os.Args[1:]); err != nil {
		logger.ErrorContext(context.Background(), "Run failed", slog.String("error", err.Error()))
		os.Exit(1)
	}
}

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

type config struct {
	sources      string
	sources6     string
	nsg          string
	port         int
	keyFile      string
	zone         string
	record       string
	recordA      string
	account      string
	list         string
	listManaged  string
	alertmanager string
	dryRun       bool
}

func (cfg config) ipv4Sinks() bool {
	return cfg.nsg != "" || cfg.recordA != "" || cfg.list != ""
}

func run(logger *slog.Logger, args []string) error {
	var cfg config
	flags := flag.NewFlagSet("homeaddr", flag.ContinueOnError)
	flags.StringVar(&cfg.sources, "sources",
		env("HOMEADDR_SOURCES", strings.Join(detect.DefaultSources, ",")),
		"comma-separated IPv4 sources that must agree")
	flags.StringVar(&cfg.sources6, "sources6",
		env("HOMEADDR_SOURCES6", strings.Join(detect.DefaultSources6, ",")),
		"comma-separated IPv6 sources that must agree on the /64")
	flags.StringVar(&cfg.nsg, "oci-nsg-id", os.Getenv("HOMEADDR_OCI_NSG_ID"),
		"OCI network security group OCID (enables the OCI sink)")
	flags.IntVar(&cfg.port, "oci-port", 22, "TCP port the OCI rule opens")
	flags.StringVar(&cfg.keyFile, "oci-private-key-file", os.Getenv("OCI_PRIVATE_KEY_FILE"),
		"OCI API signing key")
	flags.StringVar(&cfg.zone, "cloudflare-zone", os.Getenv("HOMEADDR_CF_ZONE"),
		"Cloudflare zone of the A and AAAA records")
	flags.StringVar(&cfg.record, "cloudflare-aaaa", os.Getenv("HOMEADDR_CF_AAAA_NAME"),
		"AAAA record kept in the home /64 (enables the IPv6 sink)")
	flags.StringVar(&cfg.recordA, "cloudflare-a", os.Getenv("HOMEADDR_CF_A_NAME"),
		"A record kept at the home address (enables that sink)")
	flags.StringVar(&cfg.account, "cloudflare-account", os.Getenv("HOMEADDR_CF_ACCOUNT"),
		"Cloudflare account ID of the IP list")
	flags.StringVar(&cfg.list, "cloudflare-list", os.Getenv("HOMEADDR_CF_LIST"),
		"Cloudflare IP list holding the home address (enables that sink)")
	flags.StringVar(&cfg.listManaged, "cloudflare-list-managed",
		env("HOMEADDR_CF_LIST_MANAGED", "^"+regexp.QuoteMeta(cloudflare.ListComment)+"$"),
		"comments of the IP list items this sink owns, as a regular expression")
	flags.StringVar(&cfg.alertmanager, "alertmanager-url", os.Getenv("HOMEADDR_ALERTMANAGER_URL"),
		"Alertmanager to notify when the IPv6 prefix changes")
	flags.BoolVar(&cfg.dryRun, "dry-run", false,
		"detect the addresses and read the sinks without changing them")
	showVersion := flags.Bool("version", false, "print the version")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		fmt.Println(version)
		return nil
	}
	if !cfg.ipv4Sinks() && cfg.record == "" {
		return errors.New("no sink configured")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	client := &http.Client{Timeout: 15 * time.Second}
	logger = logger.With(slog.String("version", version))

	var failures []error
	if cfg.ipv4Sinks() {
		if err := syncIPv4(ctx, logger, client, cfg); err != nil {
			failures = append(failures, fmt.Errorf("ipv4: %w", err))
		}
	}
	if cfg.record != "" {
		if err := syncIPv6(ctx, logger, client, cfg); err != nil {
			failures = append(failures, fmt.Errorf("ipv6: %w", err))
		}
	}
	return errors.Join(failures...)
}

func syncIPv4(ctx context.Context, logger *slog.Logger, client *http.Client, cfg config) error {
	addr, err := detect.IPv4(ctx, client, strings.Split(cfg.sources, ","))
	if err != nil {
		return fmt.Errorf("detect: %w", err)
	}
	logger.InfoContext(ctx, "Address detected", slog.String("ipv4", addr.String()))

	var failures []error
	if cfg.nsg != "" {
		if err := syncOCI(ctx, logger, cfg, addr); err != nil {
			failures = append(failures, fmt.Errorf("oci-nsg: %w", err))
		}
	}
	if cfg.recordA != "" || cfg.list != "" {
		if err := syncCloudflare4(ctx, logger, client, cfg, addr); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func syncOCI(ctx context.Context, logger *slog.Logger, cfg config, addr netip.Addr) error {
	key, err := os.ReadFile(cfg.keyFile)
	if err != nil {
		return fmt.Errorf("read OCI key: %w", err)
	}
	group, err := ocinsg.NewGroup(ocinsg.Credentials{
		Tenancy:     os.Getenv("OCI_TENANCY"),
		User:        os.Getenv("OCI_USER"),
		Fingerprint: os.Getenv("OCI_FINGERPRINT"),
		Region:      os.Getenv("OCI_REGION"),
		PrivateKey:  string(key),
	}, cfg.nsg)
	if err != nil {
		return err
	}
	want := ocinsg.Desired(addr, cfg.port, "homeaddr")
	if cfg.dryRun {
		rules, err := group.List(ctx)
		if err != nil {
			return err
		}
		current := make([]string, 0, len(rules))
		for _, rule := range rules {
			current = append(current, rule.Source)
		}
		logger.InfoContext(
			ctx,
			"Dry run",
			slog.String("sink", "oci-nsg"),
			slog.String("want", want.Source),
			slog.Any("current", current),
		)
		return nil
	}
	changed, err := ocinsg.Reconcile(ctx, group, want)
	if err != nil {
		return err
	}
	logger.InfoContext(
		ctx,
		"Sink in sync",
		slog.String("sink", "oci-nsg"),
		slog.String("source", want.Source),
		slog.Bool("changed", changed),
	)
	return nil
}

func syncCloudflare4(
	ctx context.Context,
	logger *slog.Logger,
	client *http.Client,
	cfg config,
	addr netip.Addr,
) error {
	var failures []error
	var managed *regexp.Regexp
	if cfg.list != "" {
		var err error
		managed, err = regexp.Compile(cfg.listManaged)
		if err != nil {
			failures = append(failures, fmt.Errorf("cloudflare-list: managed comments: %w", err))
		}
	}
	if cfg.dryRun {
		return errors.Join(failures...)
	}
	api := &cloudflare.Client{
		HTTP:  client,
		Base:  cloudflare.DefaultAPI,
		Token: os.Getenv("CLOUDFLARE_API_TOKEN"),
	}
	if cfg.recordA != "" {
		if err := syncA(ctx, logger, api, cfg, addr); err != nil {
			failures = append(failures, fmt.Errorf("cloudflare-a: %w", err))
		}
	}
	if managed != nil {
		if err := syncList(ctx, logger, api, cfg, addr, managed); err != nil {
			failures = append(failures, fmt.Errorf("cloudflare-list: %w", err))
		}
	}
	return errors.Join(failures...)
}

func syncA(
	ctx context.Context,
	logger *slog.Logger,
	api *cloudflare.Client,
	cfg config,
	addr netip.Addr,
) error {
	if cfg.zone == "" {
		return errors.New("cloudflare zone is required")
	}
	previous, changed, err := api.SyncA(ctx, cfg.zone, cfg.recordA, addr)
	if err != nil {
		return err
	}
	logger.InfoContext(
		ctx,
		"Sink in sync",
		slog.String("sink", "cloudflare-a"),
		slog.String("record", cfg.recordA),
		slog.String("address", addr.String()),
		slog.Bool("changed", changed),
		slog.Bool("created", changed && !previous.IsValid()),
	)
	return nil
}

func syncList(
	ctx context.Context,
	logger *slog.Logger,
	api *cloudflare.Client,
	cfg config,
	addr netip.Addr,
	managed *regexp.Regexp,
) error {
	if cfg.account == "" {
		return errors.New("cloudflare account is required")
	}
	changed, err := api.SyncListItem(ctx, cfg.account, cfg.list, addr, managed)
	if err != nil {
		return err
	}
	logger.InfoContext(
		ctx,
		"Sink in sync",
		slog.String("sink", "cloudflare-list"),
		slog.String("list", cfg.list),
		slog.String("address", addr.String()),
		slog.Bool("changed", changed),
	)
	return nil
}

func syncIPv6(ctx context.Context, logger *slog.Logger, client *http.Client, cfg config) error {
	addr, err := detect.IPv6(ctx, client, strings.Split(cfg.sources6, ","))
	if err != nil {
		return fmt.Errorf("detect: %w", err)
	}
	prefix := detect.Prefix64(addr)
	logger.InfoContext(ctx, "Address detected", slog.String("ipv6Prefix", prefix.String()))
	if cfg.dryRun {
		return nil
	}
	if cfg.zone == "" {
		return errors.New("cloudflare zone is required")
	}
	dns := &cloudflare.Client{
		HTTP:  client,
		Base:  cloudflare.DefaultAPI,
		Token: os.Getenv("CLOUDFLARE_API_TOKEN"),
	}
	manager := &notify.Alertmanager{HTTP: client, URL: cfg.alertmanager}
	announce := func(previous netip.Addr) error {
		if cfg.alertmanager == "" {
			return nil
		}
		return manager.Send(ctx, notify.Event{
			Name:    "HomeIPv6PrefixChanged",
			Summary: "The home IPv6 prefix changed",
			Description: fmt.Sprintf("%s moved from %s to %s.",
				cfg.record, detect.Prefix64(previous), prefix),
			Lasts: time.Hour,
		})
	}
	previous, changed, err := dns.SyncAAAA(ctx, cfg.zone, cfg.record, addr, announce)
	if err != nil {
		return fmt.Errorf("cloudflare-aaaa: %w", err)
	}
	logger.InfoContext(
		ctx,
		"Sink in sync",
		slog.String("sink", "cloudflare-aaaa"),
		slog.String("record", cfg.record),
		slog.String("prefix", prefix.String()),
		slog.Bool("changed", changed),
		slog.Bool("created", changed && !previous.IsValid()),
	)
	return nil
}
