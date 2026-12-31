package cloudflare

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"testing"
)

const (
	listsPath = "/accounts/acct/rules/lists"
	itemsPath = listsPath + "/list1/items"
	opsPath   = listsPath + "/bulk_operations/"
)

var managed = regexp.MustCompile(`^managed-by-(homeaddr|cloudflare-ddns)$`)

type fakeLists struct {
	mu         sync.Mutex
	items      []listItem
	writes     []string
	nextID     int
	pending    map[string]int
	failOps    bool
	skipAdds   bool
	failRemove bool
	emptyPage  bool
	repeatPage bool
}

func (f *fakeLists) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	reply := func(result any, after string) {
		info := map[string]any{}
		if after != "" {
			info["cursors"] = map[string]string{"after": after}
		}
		encoded, _ := json.Marshal(map[string]any{
			"success": true, "errors": []any{}, "result": result, "result_info": info,
		})
		_, _ = w.Write(encoded)
	}
	operation := func() {
		f.nextID++
		id := "op" + strconv.Itoa(f.nextID)
		f.pending[id] = 1
		reply(map[string]string{"operation_id": id}, "")
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == listsPath:
		reply([]ipList{
			{ID: "other", Name: "my_ips", Kind: "asn"},
			{ID: "list1", Name: "my_ips", Kind: "ip"},
		}, "")
	case r.Method == http.MethodGet && r.URL.Path == itemsPath:
		cursor := r.URL.Query().Get("cursor")
		if f.emptyPage && cursor == "" {
			reply([]listItem{}, "0")
			return
		}
		if f.repeatPage && cursor != "" {
			f.repeatPage = false
			reply(f.items[:1], cursor)
			return
		}
		// Two items per page, so every listing crosses a page boundary.
		start, _ := strconv.Atoi(cursor)
		end := min(start+2, len(f.items))
		after := ""
		if end < len(f.items) {
			after = strconv.Itoa(end)
		}
		reply(f.items[start:end], after)
	case r.Method == http.MethodPost && r.URL.Path == itemsPath:
		var body []map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.writes = append(f.writes, fmt.Sprintf("add %s %s", body[0]["ip"], body[0]["comment"]))
		if !f.skipAdds {
			for _, item := range body {
				f.nextID++
				f.items = append(f.items, listItem{
					ID: "i" + strconv.Itoa(f.nextID), IP: item["ip"], Comment: item["comment"],
				})
			}
		}
		operation()
	case r.Method == http.MethodDelete && r.URL.Path == itemsPath:
		if f.failRemove {
			w.WriteHeader(http.StatusServiceUnavailable)
			reply(nil, "")
			return
		}
		var body struct {
			Items []map[string]string `json:"items"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		for _, gone := range body.Items {
			f.writes = append(f.writes, "remove "+gone["id"])
			f.items = slices.DeleteFunc(
				f.items,
				func(item listItem) bool { return item.ID == gone["id"] },
			)
		}
		operation()
	case r.Method == http.MethodGet && len(r.URL.Path) > len(opsPath) && r.URL.Path[:len(opsPath)] == opsPath:
		id := r.URL.Path[len(opsPath):]
		status := "completed"
		switch {
		case f.failOps:
			status = "failed"
		case f.pending[id] > 0:
			f.pending[id]--
			status = "running"
		}
		reply(map[string]string{"id": id, "status": status, "error": "boom"}, "")
	default:
		http.Error(w, "unexpected "+r.Method+" "+r.URL.String(), http.StatusBadRequest)
	}
}

func listClient(t *testing.T, api *fakeLists) *Client {
	t.Helper()
	api.pending = map[string]int{}
	server := httptest.NewServer(api)
	t.Cleanup(server.Close)
	return &Client{HTTP: server.Client(), Base: server.URL, Token: "token", Poll: 1}
}

var static = []listItem{
	{ID: "s1", IP: "192.0.2.1"},
	{ID: "s2", IP: "192.0.2.2"},
	{ID: "s3", IP: "192.0.2.0/24"},
}

func TestSyncListItemKeepsAnyItemHoldingTheAddress(t *testing.T) {
	api := &fakeLists{items: append(slices.Clone(static),
		listItem{ID: "h", IP: "198.51.100.7/32", Comment: "managed-by-cloudflare-ddns"})}
	changed, err := listClient(t, api).SyncListItem(t.Context(), "acct", "my_ips", home4, managed)
	if err != nil || changed || len(api.writes) != 0 {
		t.Fatalf("changed=%v err=%v writes=%v", changed, err, api.writes)
	}
}

func TestSyncListItemFollowsTheCursorOnAnEmptyPage(t *testing.T) {
	api := &fakeLists{
		emptyPage: true,
		items:     []listItem{{ID: "static", IP: home4.String()}},
	}
	changed, err := listClient(t, api).SyncListItem(t.Context(), "acct", "my_ips", home4, managed)
	if err != nil || changed || len(api.writes) != 0 {
		t.Fatalf("changed=%v err=%v writes=%v", changed, err, api.writes)
	}
}

func TestSyncListItemRejectsRepeatedCursors(t *testing.T) {
	api := &fakeLists{repeatPage: true, items: slices.Clone(static)}
	changed, err := listClient(t, api).SyncListItem(t.Context(), "acct", "my_ips", home4, managed)
	if err == nil || changed || len(api.writes) != 0 {
		t.Fatalf("changed=%v err=%v writes=%v", changed, err, api.writes)
	}
}

func TestSyncListItemAddsBeforeRemovingStaleItems(t *testing.T) {
	api := &fakeLists{items: append(slices.Clone(static),
		listItem{ID: "old1", IP: "198.51.100.8", Comment: "managed-by-cloudflare-ddns"},
		listItem{ID: "old2", IP: "198.51.100.9", Comment: ListComment},
		listItem{ID: "hand", IP: "198.51.100.10", Comment: "added by hand"})}
	changed, err := listClient(t, api).SyncListItem(t.Context(), "acct", "my_ips", home4, managed)
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	want := "[add 198.51.100.7 managed-by-homeaddr remove old1 remove old2]"
	if fmt.Sprint(api.writes) != want {
		t.Fatalf("writes %v", api.writes)
	}
	left := make([]string, 0, len(api.items))
	for _, item := range api.items {
		left = append(left, item.IP)
	}
	if fmt.Sprint(left) != "[192.0.2.1 192.0.2.2 192.0.2.0/24 198.51.100.10 198.51.100.7]" {
		t.Fatalf("left %v", left)
	}
}

func TestSyncListItemKeepsOldItemsWhenTheAddFails(t *testing.T) {
	api := &fakeLists{
		failOps: true,
		items:   []listItem{{ID: "old", IP: "198.51.100.8", Comment: ListComment}},
	}
	changed, err := listClient(t, api).SyncListItem(t.Context(), "acct", "my_ips", home4, managed)
	if err == nil || changed || fmt.Sprint(api.writes) != "[add 198.51.100.7 managed-by-homeaddr]" {
		t.Fatalf("changed=%v err=%v writes=%v", changed, err, api.writes)
	}
}

func TestSyncListItemKeepsOldItemsUntilTheAddIsVisible(t *testing.T) {
	api := &fakeLists{
		items:    []listItem{{ID: "old", IP: "198.51.100.8", Comment: ListComment}},
		skipAdds: true,
	}
	c := listClient(t, api)
	if _, err := c.SyncListItem(t.Context(), "acct", "my_ips", home4, managed); err == nil {
		t.Fatal("accepted a missing replacement")
	}
	if len(api.items) != 1 || api.items[0].ID != "old" {
		t.Fatalf("lost the old item: writes=%v", api.writes)
	}

	api.skipAdds = false
	changed, err := c.SyncListItem(t.Context(), "acct", "my_ips", home4, managed)
	if err != nil || !changed || len(api.items) != 1 || api.items[0].IP != home4.String() {
		t.Fatalf("retry changed=%v err=%v writes=%v", changed, err, api.writes)
	}
}

func TestSyncListItemVerifiesTheResult(t *testing.T) {
	api := &fakeLists{skipAdds: true}
	changed, err := listClient(t, api).SyncListItem(t.Context(), "acct", "my_ips", home4, managed)
	if err == nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
}

func TestSyncListItemRetriesOnlyTheFailedCleanup(t *testing.T) {
	api := &fakeLists{
		items:      []listItem{{ID: "old", IP: "198.51.100.8", Comment: ListComment}},
		failRemove: true,
	}
	c := listClient(t, api)
	for _, wantChanged := range []bool{true, false} {
		changed, err := c.SyncListItem(t.Context(), "acct", "my_ips", home4, managed)
		if err == nil || changed != wantChanged || len(api.items) != 2 {
			t.Fatalf("changed=%v want=%v err=%v writes=%v", changed, wantChanged, err, api.writes)
		}
	}

	api.failRemove = false
	changed, err := c.SyncListItem(t.Context(), "acct", "my_ips", home4, managed)
	if err != nil || !changed || len(api.items) != 1 || api.items[0].IP != home4.String() {
		t.Fatalf("retry changed=%v err=%v writes=%v", changed, err, api.writes)
	}
}

func TestSyncListItemRefusesIPv6AndUnknownLists(t *testing.T) {
	api := &fakeLists{}
	c := listClient(t, api)
	if _, err := c.SyncListItem(t.Context(), "acct", "my_ips", home, managed); err == nil {
		t.Error("accepted IPv6")
	}
	if _, err := c.SyncListItem(t.Context(), "acct", "missing", home4, managed); err == nil {
		t.Error("accepted an unknown list")
	}
	if len(api.writes) != 0 {
		t.Fatalf("wrote %v", api.writes)
	}
}

func TestItemAddr(t *testing.T) {
	for value, want := range map[string]string{
		"198.51.100.7":    "198.51.100.7",
		"198.51.100.7/32": "198.51.100.7",
		"198.51.100.0/24": "invalid IP",
		"2001:db8::/64":   "invalid IP",
		"junk":            "invalid IP",
	} {
		if got := itemAddr(value); got.String() != want {
			t.Errorf("itemAddr(%q) = %s, want %s", value, got, want)
		}
	}
}
