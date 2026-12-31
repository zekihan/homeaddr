package main

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"testing"
)

type dnsTransport struct {
	lookups int
}

func (d *dnsTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var body string
	switch req.Method + " " + req.URL.Path {
	case "GET /client/v4/zones":
		body = `{"success":true,"result":[{"id":"zone1"}]}`
	case "GET /client/v4/zones/zone1/dns_records":
		d.lookups++
		body = `{"success":true,"result":[{"id":"r1","content":"198.51.100.7"}]}`
	default:
		return nil, fmt.Errorf("unexpected request %s %s", req.Method, req.URL.Path)
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader(body)),
	}, nil
}

func TestSyncCloudflare4IsolatesListErrors(t *testing.T) {
	t.Setenv("CLOUDFLARE_API_TOKEN", "")
	logger := slog.New(slog.DiscardHandler)
	addr := netip.MustParseAddr("198.51.100.7")
	cfg := config{zone: "example.com", recordA: "home.example.com", listManaged: "("}
	for _, list := range []string{"", "my_ips"} {
		cfg.list = list
		dns := &dnsTransport{}
		err := syncCloudflare4(t.Context(), logger, &http.Client{Transport: dns}, cfg, addr)
		if dns.lookups != 1 {
			t.Errorf("list=%q: DNS lookups=%d, want 1", list, dns.lookups)
		}
		if list == "" && err != nil {
			t.Errorf("disabled list: %v", err)
		}
		if list != "" &&
			(err == nil || !strings.Contains(err.Error(), "cloudflare-list: managed comments")) {
			t.Errorf("missing list error: %v", err)
		}
	}
}

func TestSyncCloudflare4ValidatesOnlyEnabledListsInDryRun(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	addr := netip.MustParseAddr("198.51.100.7")
	cfg := config{recordA: "home.example.com", listManaged: "(", dryRun: true}
	if err := syncCloudflare4(t.Context(), logger, nil, cfg, addr); err != nil {
		t.Fatalf("disabled list: %v", err)
	}
	cfg.list = "my_ips"
	if err := syncCloudflare4(t.Context(), logger, nil, cfg, addr); err == nil {
		t.Fatal("accepted invalid filter for an enabled list")
	}
}
