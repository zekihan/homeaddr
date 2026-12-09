package detect

import (
	"fmt"
	"net/http"
	"net/http/httptest"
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
