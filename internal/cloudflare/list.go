package cloudflare

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// ListComment marks the list items this sink adds.
const ListComment = "managed-by-homeaddr"

type ipList struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`
}

type listItem struct {
	ID      string `json:"id"`
	IP      string `json:"ip"`
	Comment string `json:"comment"`
}

type operation struct {
	ID     string `json:"operation_id"` //nolint:tagliatelle // Cloudflare's field name.
	Status string `json:"status"`
	Error  string `json:"error"`
}

// SyncListItem keeps addr in the account's IP list named list. The items whose
// comment matches managed belong to this sink; every other item is left
// alone. The home address is added first, with ListComment, unless some item
// already holds it. Only after the address is visible are stale managed items
// removed. A changed list is read back to verify the result.
func (c *Client) SyncListItem(
	ctx context.Context,
	account, list string,
	addr netip.Addr,
	managed *regexp.Regexp,
) (bool, error) {
	if !addr.Is4() {
		return false, errors.New("the IP list item needs an IPv4 address")
	}
	base, err := c.listPath(ctx, account, list)
	if err != nil {
		return false, err
	}
	present, stale, err := c.compare(ctx, base, addr, managed)
	if err != nil {
		return false, err
	}
	added := !present
	if added {
		items := []map[string]string{{"ip": addr.String(), "comment": ListComment}}
		if err := c.bulk(ctx, account, http.MethodPost, base+"/items", items); err != nil {
			return false, fmt.Errorf("add %s: %w", addr, err)
		}
		present, stale, err = c.compare(ctx, base, addr, managed)
		if err != nil {
			return true, fmt.Errorf("verify added item: %w", err)
		}
		if !present {
			return true, errors.New("home address missing after add")
		}
	}
	if len(stale) == 0 {
		return added, nil
	}
	ids := make([]map[string]string, 0, len(stale))
	for _, item := range stale {
		ids = append(ids, map[string]string{"id": item.ID})
	}
	body := map[string]any{"items": ids}
	if err := c.bulk(ctx, account, http.MethodDelete, base+"/items", body); err != nil {
		return added, fmt.Errorf("remove stale items: %w", err)
	}
	present, stale, err = c.compare(ctx, base, addr, managed)
	if err != nil {
		return true, fmt.Errorf("verify: %w", err)
	}
	if !present || len(stale) > 0 {
		return true, fmt.Errorf(
			"verify: home address present=%v, %d stale items",
			present,
			len(stale),
		)
	}
	return true, nil
}

func (c *Client) listPath(ctx context.Context, account, name string) (string, error) {
	accountPath := "/accounts/" + url.PathEscape(account) + "/rules/lists"
	var lists []ipList
	if err := c.call(ctx, http.MethodGet, accountPath, nil, nil, &lists); err != nil {
		return "", err
	}
	var found []ipList
	for _, list := range lists {
		if list.Name == name && list.Kind == "ip" {
			found = append(found, list)
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("found %d IP lists named %s", len(found), name)
	}
	return accountPath + "/" + url.PathEscape(found[0].ID), nil
}

// compare reports whether any item holds addr, and which managed items hold
// something else.
func (c *Client) compare(
	ctx context.Context,
	base string,
	addr netip.Addr,
	managed *regexp.Regexp,
) (bool, []listItem, error) {
	var (
		present bool
		stale   []listItem
		cursor  string
	)
	seen := make(map[string]struct{})
	for {
		query := url.Values{"per_page": {"500"}}
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		var items []listItem
		next, err := c.page(ctx, http.MethodGet, base+"/items", query, nil, &items)
		if err != nil {
			return false, nil, err
		}
		for _, item := range items {
			if itemAddr(item.IP) == addr {
				present = true
			} else if managed.MatchString(item.Comment) {
				stale = append(stale, item)
			}
		}
		if next == "" {
			return present, stale, nil
		}
		if _, repeated := seen[next]; repeated {
			return false, nil, errors.New("repeated cursor while reading IP list")
		}
		seen[next] = struct{}{}
		cursor = next
	}
}

// itemAddr returns the single address an item covers, or the zero Addr when
// it covers a range.
func itemAddr(value string) netip.Addr {
	if !strings.Contains(value, "/") {
		addr, err := netip.ParseAddr(value)
		if err != nil {
			return netip.Addr{}
		}
		return addr
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil || prefix.Bits() != prefix.Addr().BitLen() {
		return netip.Addr{}
	}
	return prefix.Addr()
}

// bulk starts an asynchronous list change and waits for it to finish.
func (c *Client) bulk(ctx context.Context, account, method, path string, body any) error {
	var op operation
	if err := c.call(ctx, method, path, nil, body, &op); err != nil {
		return err
	}
	if op.ID == "" {
		return errors.New("no operation ID in the reply")
	}
	poll := c.Poll
	if poll <= 0 {
		poll = time.Second
	}
	status := "/accounts/" + url.PathEscape(account) +
		"/rules/lists/bulk_operations/" + url.PathEscape(op.ID)
	for {
		var state operation
		if err := c.call(ctx, http.MethodGet, status, nil, nil, &state); err != nil {
			return err
		}
		switch state.Status {
		case "completed":
			return nil
		case "failed":
			return fmt.Errorf("operation %s failed: %s", op.ID, state.Error)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("operation %s still %s: %w", op.ID, state.Status, ctx.Err())
		case <-time.After(poll):
		}
	}
}
