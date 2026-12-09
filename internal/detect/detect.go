// Package detect finds the home network's public IPv4 address.
package detect

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
)

// DefaultSources must all answer with the same address before anything is
// written.
var DefaultSources = []string{
	"https://1.1.1.1/cdn-cgi/trace",
	"https://api.ipify.org",
}

const maxBody = 4096

var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/3"),
}

// IPv4 asks every source and returns the address only if all of them agree.
func IPv4(ctx context.Context, client *http.Client, sources []string) (netip.Addr, error) {
	if len(sources) == 0 {
		return netip.Addr{}, errors.New("no address sources configured")
	}
	var agreed netip.Addr
	for _, source := range sources {
		addr, err := fetch(ctx, client, source)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("%s: %w", source, err)
		}
		if agreed.IsValid() && addr != agreed {
			return netip.Addr{}, fmt.Errorf("sources disagree: %s and %s", agreed, addr)
		}
		agreed = addr
	}
	return agreed, nil
}

func fetch(ctx context.Context, client *http.Client, source string) (netip.Addr, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return netip.Addr{}, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return netip.Addr{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return netip.Addr{}, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return netip.Addr{}, err
	}
	return Parse(string(body))
}

// Parse reads a bare address or a Cloudflare trace (`ip=` line) and accepts
// only a public IPv4 address.
func Parse(body string) (netip.Addr, error) {
	text := strings.TrimSpace(body)
	scanner := bufio.NewScanner(strings.NewReader(body))
	for scanner.Scan() {
		if value, ok := strings.CutPrefix(scanner.Text(), "ip="); ok {
			text = strings.TrimSpace(value)
			break
		}
	}
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Addr{}, errors.New("response is not an IP address")
	}
	addr = addr.Unmap()
	if !addr.Is4() {
		return netip.Addr{}, fmt.Errorf("%s is not IPv4", addr)
	}
	for _, prefix := range nonPublic {
		if prefix.Contains(addr) {
			return netip.Addr{}, fmt.Errorf("%s is not a public address", addr)
		}
	}
	return addr, nil
}
