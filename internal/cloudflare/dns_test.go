package cloudflare

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
)

type fakeAPI struct {
	mu           sync.Mutex
	kind         string
	records      []record
	writes       []string
	bodies       []map[string]any
	rejectWrites bool
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer token" {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"success":false,"errors":[{"code":10000,"message":"auth"}]}`)
		return
	}
	reply := func(result any) {
		encoded, _ := json.Marshal(
			map[string]any{"success": true, "errors": []any{}, "result": result},
		)
		_, _ = w.Write(encoded)
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/zones":
		if r.URL.Query().Get("name") != "example.com" {
			reply([]any{})
			return
		}
		reply([]record{{ID: "zone1"}})
	case r.Method == http.MethodGet && r.URL.Path == "/zones/zone1/dns_records":
		kind := f.kind
		if kind == "" {
			kind = "AAAA"
		}
		if r.URL.Query().Get("type") != kind || r.URL.Query().Get("name") != "home.example.com" {
			t := r.URL.Query()
			http.Error(w, fmt.Sprint("bad query ", t), http.StatusBadRequest)
			return
		}
		reply(f.records)
	default:
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.writes = append(f.writes, r.Method+" "+r.URL.Path)
		f.bodies = append(f.bodies, body)
		if f.rejectWrites {
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprint(w, `{"success":false}`)
			return
		}
		reply(map[string]any{})
	}
}

func client(t *testing.T, api *fakeAPI) *Client {
	t.Helper()
	server := httptest.NewServer(api)
	t.Cleanup(server.Close)
	return &Client{HTTP: server.Client(), Base: server.URL, Token: "token"}
}

var home = netip.MustParseAddr("2a00:1450:4001:80b::1")

func TestSyncAAAAKeepsAnAddressInTheSamePrefix(t *testing.T) {
	api := &fakeAPI{records: []record{{ID: "r1", Content: "2a00:1450:4001:80b:9702::5eb9"}}}
	previous, changed, err := client(
		t,
		api,
	).SyncAAAA(t.Context(), "example.com", "home.example.com", home, nil)
	if err != nil || changed || previous.String() != "2a00:1450:4001:80b:9702::5eb9" {
		t.Fatalf("previous=%s changed=%v err=%v", previous, changed, err)
	}
	if len(api.writes) != 0 {
		t.Fatalf("wrote %v", api.writes)
	}
}

func TestSyncAAAARewritesANewPrefix(t *testing.T) {
	api := &fakeAPI{records: []record{{ID: "r1", Content: "2a00:1450:4001:80c::7"}}}
	previous, changed, err := client(
		t,
		api,
	).SyncAAAA(t.Context(), "example.com", "home.example.com", home, nil)
	if err != nil || !changed || previous.String() != "2a00:1450:4001:80c::7" {
		t.Fatalf("previous=%s changed=%v err=%v", previous, changed, err)
	}
	if fmt.Sprint(api.writes) != "[PATCH /zones/zone1/dns_records/r1]" {
		t.Fatalf("writes %v", api.writes)
	}
	body := api.bodies[0]
	if body["content"] != home.String() || body["proxied"] != false || body["type"] != "AAAA" {
		t.Fatalf("body %v", body)
	}
}

func TestSyncAAAACreatesAMissingRecord(t *testing.T) {
	api := &fakeAPI{}
	previous, changed, err := client(
		t,
		api,
	).SyncAAAA(t.Context(), "example.com", "home.example.com", home, nil)
	if err != nil || !changed || previous.IsValid() {
		t.Fatalf("previous=%s changed=%v err=%v", previous, changed, err)
	}
	if fmt.Sprint(api.writes) != "[POST /zones/zone1/dns_records]" {
		t.Fatalf("writes %v", api.writes)
	}
}

func TestSyncAAAARefusesAmbiguousOrInvalidInput(t *testing.T) {
	api := &fakeAPI{records: []record{{ID: "a", Content: "2a00::1"}, {ID: "b", Content: "2a00::2"}}}
	c := client(t, api)
	if _, _, err := c.SyncAAAA(
		t.Context(),
		"example.com",
		"home.example.com",
		home,
		nil,
	); err == nil {
		t.Error("accepted two records")
	}
	if _, _, err := c.SyncAAAA(
		t.Context(),
		"missing.example",
		"home.example.com",
		home,
		nil,
	); err == nil {
		t.Error("accepted an unknown zone")
	}
	if _, _, err := c.SyncAAAA(
		t.Context(),
		"example.com",
		"home.example.com",
		netip.MustParseAddr("198.41.0.4"),
		nil,
	); err == nil {
		t.Error("accepted IPv4 content")
	}
	c.Token = "wrong"
	if _, _, err := c.SyncAAAA(
		t.Context(),
		"example.com",
		"home.example.com",
		home,
		nil,
	); err == nil {
		t.Error("accepted a rejected token")
	}
	if len(api.writes) != 0 {
		t.Fatalf("wrote %v", api.writes)
	}
}

func TestSyncAAAAStopsWhenTheHookFails(t *testing.T) {
	api := &fakeAPI{records: []record{{ID: "r1", Content: "2a00:1450:4001:80c::7"}}}
	var seen netip.Addr
	hook := func(previous netip.Addr) error {
		seen = previous
		return errors.New("notify failed")
	}
	_, changed, err := client(
		t,
		api,
	).SyncAAAA(t.Context(), "example.com", "home.example.com", home, hook)
	if err == nil || changed || len(api.writes) != 0 || seen.String() != "2a00:1450:4001:80c::7" {
		t.Fatalf("changed=%v err=%v writes=%v seen=%s", changed, err, api.writes, seen)
	}
}

func TestSyncAAAARefusesIncompleteRecords(t *testing.T) {
	for name, existing := range map[string]record{
		"missing content": {ID: "r1"},
		"wrong family":    {ID: "r1", Content: "198.51.100.9"},
		"missing ID":      {Content: "2001:db8::5"},
	} {
		api := &fakeAPI{records: []record{existing}}
		announced := false
		hook := func(netip.Addr) error {
			announced = true
			return nil
		}
		_, changed, err := client(t, api).SyncAAAA(
			t.Context(), "example.com", "home.example.com", home, hook,
		)
		if err == nil || changed || announced || len(api.writes) > 0 {
			t.Errorf("%s: changed=%v err=%v announced=%v writes=%v",
				name, changed, err, announced, api.writes)
		}
	}
}

var home4 = netip.MustParseAddr("198.51.100.7")

func TestSyncAReportsFailedCreate(t *testing.T) {
	api := &fakeAPI{kind: "A", rejectWrites: true}
	c := client(t, api)
	_, changed, err := c.SyncA(t.Context(), "example.com", "home.example.com", home4)
	if err == nil || changed || len(api.writes) != 1 {
		t.Fatalf("changed=%v err=%v writes=%v", changed, err, api.writes)
	}

	api.rejectWrites = false
	_, changed, err = c.SyncA(t.Context(), "example.com", "home.example.com", home4)
	if err != nil || !changed || len(api.writes) != 2 {
		t.Fatalf("retry changed=%v err=%v writes=%v", changed, err, api.writes)
	}
}

func TestCallRejectsAWriteRedirectedToGet(t *testing.T) {
	var method string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/dns_records" {
			http.Redirect(w, r, "/dns_records/", http.StatusMovedPermanently)
			return
		}
		method = r.Method
		fmt.Fprint(w, `{"success":true,"result":[]}`)
	}))
	t.Cleanup(server.Close)
	c := &Client{HTTP: server.Client(), Base: server.URL}
	err := c.call(t.Context(), http.MethodPost, "/dns_records", nil, map[string]string{
		"type": "A", "content": home4.String(),
	}, nil)
	if method != http.MethodGet || err == nil {
		t.Fatalf("final method=%s err=%v, want a failed write", method, err)
	}
}

func TestSyncAKeepsTheSameAddress(t *testing.T) {
	api := &fakeAPI{kind: "A", records: []record{{ID: "r1", Content: "198.51.100.7"}}}
	previous, changed, err := client(
		t,
		api,
	).SyncA(t.Context(), "example.com", "home.example.com", home4)
	if err != nil || changed || previous != home4 || len(api.writes) != 0 {
		t.Fatalf("previous=%s changed=%v err=%v writes=%v", previous, changed, err, api.writes)
	}
}

func TestSyncARewritesAnyOtherAddress(t *testing.T) {
	api := &fakeAPI{kind: "A", records: []record{{ID: "r1", Content: "198.51.100.8"}}}
	previous, changed, err := client(
		t,
		api,
	).SyncA(t.Context(), "example.com", "home.example.com", home4)
	if err != nil || !changed || previous.String() != "198.51.100.8" {
		t.Fatalf("previous=%s changed=%v err=%v", previous, changed, err)
	}
	if fmt.Sprint(api.writes) != "[PATCH /zones/zone1/dns_records/r1]" {
		t.Fatalf("writes %v", api.writes)
	}
	body := api.bodies[0]
	if body["content"] != home4.String() || body["proxied"] != false || body["type"] != "A" {
		t.Fatalf("body %v", body)
	}
}

func TestSyncARefusesIPv6AndTwoRecords(t *testing.T) {
	api := &fakeAPI{
		kind:    "A",
		records: []record{{ID: "a", Content: "198.51.100.7"}, {ID: "b", Content: "198.51.100.8"}},
	}
	c := client(t, api)
	if _, _, err := c.SyncA(t.Context(), "example.com", "home.example.com", home4); err == nil {
		t.Error("accepted two records")
	}
	if _, _, err := c.SyncA(t.Context(), "example.com", "home.example.com", home); err == nil {
		t.Error("accepted IPv6 content")
	}
	if len(api.writes) != 0 {
		t.Fatalf("wrote %v", api.writes)
	}
}
