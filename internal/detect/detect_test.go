package detect

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for body, want := range map[string]string{
		"198.41.0.4\n":                          "198.41.0.4",
		"fl=1\nh=1.1.1.1\nip=203.1.113.9\nts=1": "203.1.113.9",
		"::ffff:8.8.8.8":                        "8.8.8.8",
	} {
		got, err := Parse(body)
		if err != nil || got.String() != want {
			t.Errorf("Parse(%q) = %v, %v; want %s", body, got, err, want)
		}
	}
	for _, body := range []string{
		"", "nonsense", "2001:4860::8888", "192.168.1.10", "100.64.1.1",
		"10.0.0.1", "127.0.0.1", "203.0.113.5", "ip=\n",
	} {
		if got, err := Parse(body); err == nil {
			t.Errorf("Parse(%q) accepted %s", body, got)
		}
	}
}

func source(t *testing.T, status int, body string) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	t.Cleanup(server.Close)
	return server.URL
}

func TestIPv4RequiresAgreement(t *testing.T) {
	ctx := t.Context()
	trace := source(t, http.StatusOK, "fl=1\nip=198.41.0.4\n")
	plain := source(t, http.StatusOK, "198.41.0.4")
	other := source(t, http.StatusOK, "198.41.0.5")
	broken := source(t, http.StatusBadGateway, "")

	got, err := IPv4(ctx, http.DefaultClient, []string{trace, plain})
	if err != nil || got.String() != "198.41.0.4" {
		t.Fatalf("agreeing sources: %v, %v", got, err)
	}
	for name, sources := range map[string][]string{
		"disagree":    {trace, other},
		"one failing": {trace, broken},
		"none":        nil,
	} {
		if got, err := IPv4(ctx, http.DefaultClient, sources); err == nil {
			t.Errorf("%s: accepted %s", name, got)
		} else if name == "disagree" && !strings.Contains(err.Error(), "disagree") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestIPv4RequiresCompleteSourceReplies(t *testing.T) {
	const trace = "ip=198.41.0.4\n"
	body := trace + strings.Repeat("\n", maxBody-len(trace))
	plain := source(t, http.StatusOK, "198.41.0.4")
	atLimit := source(t, http.StatusOK, body)
	overLimit := source(t, http.StatusOK, body+"\n")
	partial := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)+1))
		fmt.Fprint(w, body)
	}))
	t.Cleanup(partial.Close)

	if _, err := IPv4(t.Context(), http.DefaultClient, []string{plain, atLimit}); err != nil {
		t.Fatalf("complete reply at the limit: %v", err)
	}
	for name, url := range map[string]string{"oversized": overLimit, "interrupted": partial.URL} {
		got, err := IPv4(t.Context(), http.DefaultClient, []string{plain, url})
		if err == nil || got.IsValid() {
			t.Errorf("%s: accepted a partial source reply", name)
		}
	}
}

func TestParse6(t *testing.T) {
	for body, want := range map[string]string{
		"2a00:1450:4001:80b::200e\n":          "2a00:1450:4001:80b::200e",
		"fl=1\nip=2606:4700:4700::1111\nts=1": "2606:4700:4700::1111",
	} {
		got, err := Parse6(body)
		if err != nil || got.String() != want {
			t.Errorf("Parse6(%q) = %v, %v; want %s", body, got, err, want)
		}
	}
	for _, body := range []string{
		"", "198.41.0.4", "::ffff:8.8.8.8", "fd12:3456:789a::1", "fe80::1",
		"::1", "2001:db8::1", "ff02::1", "2a00:1450::1%eth0",
	} {
		if got, err := Parse6(body); err == nil {
			t.Errorf("Parse6(%q) accepted %s", body, got)
		}
	}
}

func TestIPv6AgreesOnThePrefix(t *testing.T) {
	ctx := t.Context()
	one := source(t, http.StatusOK, "ip=2a00:1450:4001:80b::1\n")
	sameNet := source(t, http.StatusOK, "2a00:1450:4001:80b:abcd::9")
	otherNet := source(t, http.StatusOK, "2a00:1450:4001:80c::1")

	got, err := IPv6(ctx, http.DefaultClient, []string{one, sameNet})
	if err != nil || got.String() != "2a00:1450:4001:80b::1" {
		t.Fatalf("same /64: %v, %v", got, err)
	}
	if got, err := IPv6(ctx, http.DefaultClient, []string{one, otherNet}); err == nil {
		t.Errorf("different /64 accepted: %s", got)
	}
	if Prefix64(got).String() != "2a00:1450:4001:80b::/64" {
		t.Errorf("Prefix64 = %s", Prefix64(got))
	}
}
