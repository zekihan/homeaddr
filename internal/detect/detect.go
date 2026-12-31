// Package detect finds the home network's public IPv4 address and IPv6 /64.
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

// DefaultSources must all answer with the same IPv4 address before anything
// is written.
var DefaultSources = []string{
	"https://1.1.1.1/cdn-cgi/trace",
	"https://api.ipify.org",
}

// DefaultSources6 must all answer from the same IPv6 /64.
var DefaultSources6 = []string{
	"https://[2606:4700:4700::1111]/cdn-cgi/trace",
	"https://api6.ipify.org",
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

var (
	globalUnicast6 = netip.MustParsePrefix("2000::/3")
	documentation6 = netip.MustParsePrefix("2001:db8::/32")
)

// IPv4 asks every source and returns the address only if all of them agree.
func IPv4(ctx context.Context, client *http.Client, sources []string) (netip.Addr, error) {
	return agree(ctx, client, sources, Parse, func(a, b netip.Addr) bool { return a == b })
}

// IPv6 asks every source and returns the first address only if every answer
// lies in the same /64. Hosts behind the same router may present different
// interface IDs, but never a different prefix.
func IPv6(ctx context.Context, client *http.Client, sources []string) (netip.Addr, error) {
	return agree(ctx, client, sources, Parse6, func(a, b netip.Addr) bool {
		return Prefix64(a) == Prefix64(b)
	})
}

// Prefix64 is the /64 an IPv6 address belongs to.
func Prefix64(addr netip.Addr) netip.Prefix {
	return netip.PrefixFrom(addr, 64).Masked()
}

func agree(
	ctx context.Context,
	client *http.Client,
	sources []string,
	parse func(string) (netip.Addr, error),
	same func(a, b netip.Addr) bool,
) (netip.Addr, error) {
	if len(sources) == 0 {
		return netip.Addr{}, errors.New("no address sources configured")
	}
	var agreed netip.Addr
	for _, source := range sources {
		body, err := fetch(ctx, client, source)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("%s: %w", source, err)
		}
		addr, err := parse(body)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("%s: %w", source, err)
		}
		if !agreed.IsValid() {
			agreed = addr
		} else if !same(agreed, addr) {
			return netip.Addr{}, fmt.Errorf("sources disagree: %s and %s", agreed, addr)
		}
	}
	return agreed, nil
}

func fetch(ctx context.Context, client *http.Client, source string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return "", err
	}
	if len(body) > maxBody {
		return "", fmt.Errorf("address source reply exceeds %d bytes", maxBody)
	}
	return string(body), nil
}

func address(body string) (netip.Addr, error) {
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
	return addr, nil
}

// Parse reads a bare address or a Cloudflare trace (`ip=` line) and accepts
// only a public IPv4 address.
func Parse(body string) (netip.Addr, error) {
	addr, err := address(body)
	if err != nil {
		return netip.Addr{}, err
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

// Parse6 is Parse for a global unicast IPv6 address.
func Parse6(body string) (netip.Addr, error) {
	addr, err := address(body)
	if err != nil {
		return netip.Addr{}, err
	}
	if !addr.Is6() || addr.Is4In6() || addr.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("%s is not IPv6", addr)
	}
	if !globalUnicast6.Contains(addr) || documentation6.Contains(addr) {
		return netip.Addr{}, fmt.Errorf("%s is not a public address", addr)
	}
	return addr, nil
}
