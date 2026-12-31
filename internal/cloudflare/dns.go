// Package cloudflare keeps Cloudflare DNS records and IP list items at the
// home address.
package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

// DefaultAPI is Cloudflare's v4 API base URL.
const DefaultAPI = "https://api.cloudflare.com/client/v4"

const comment = "Managed by homeaddr"

// Client calls the Cloudflare API with a scoped API token.
type Client struct {
	HTTP  *http.Client
	Base  string
	Token string
	// Poll is how often an asynchronous list change is checked; zero means
	// once a second.
	Poll time.Duration
}

type envelope struct {
	Success    bool            `json:"success"`
	Errors     []apiError      `json:"errors"`
	Result     json.RawMessage `json:"result"`
	ResultInfo struct {
		Cursors struct {
			After string `json:"after"`
		} `json:"cursors"`
	} `json:"result_info"`
}

type apiError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type record struct {
	ID      string `json:"id"`
	Content string `json:"content"`
}

func (c *Client) call(
	ctx context.Context,
	method, path string,
	query url.Values,
	body, out any,
) error {
	_, err := c.page(ctx, method, path, query, body, out)
	return err
}

// page is call that also returns the cursor of the next page, if any.
func (c *Client) page(
	ctx context.Context,
	method, path string,
	query url.Values,
	body, out any,
) (string, error) {
	target := c.Base + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return "", err
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.Request != nil && resp.Request.Method != method {
		return "", fmt.Errorf("%s %s: redirected to %s", method, path, resp.Request.Method)
	}
	var reply envelope
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&reply); err != nil {
		return "", fmt.Errorf("%s %s: HTTP %d, unreadable reply", method, path, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK || !reply.Success {
		return "", fmt.Errorf("%s %s: HTTP %d %v", method, path, resp.StatusCode, reply.Errors)
	}
	after := reply.ResultInfo.Cursors.After
	if out == nil {
		return after, nil
	}
	return after, json.Unmarshal(reply.Result, out)
}

func (c *Client) zoneID(ctx context.Context, zone string) (string, error) {
	var zones []record
	if err := c.call(
		ctx,
		http.MethodGet,
		"/zones",
		url.Values{"name": {zone}},
		nil,
		&zones,
	); err != nil {
		return "", err
	}
	if len(zones) != 1 {
		return "", fmt.Errorf("found %d zones named %s", len(zones), zone)
	}
	return zones[0].ID, nil
}

// SyncA points the one A record `name` at addr. It returns the record's
// previous address, which is invalid when the record did not exist.
func (c *Client) SyncA(
	ctx context.Context,
	zone, name string,
	addr netip.Addr,
) (netip.Addr, bool, error) {
	if !addr.Is4() {
		return netip.Addr{}, false, errors.New("the A record needs an IPv4 address")
	}
	return c.syncRecord(ctx, zone, name, "A", addr, func(previous netip.Addr) bool {
		return previous == addr
	}, nil)
}

// SyncAAAA points the one AAAA record `name` at addr unless it already holds
// an address in addr's /64; other interface IDs in the home prefix are as good
// for every consumer and avoid needless rewrites. beforeRewrite, if set, runs
// before an existing record moves to a new prefix; its error stops the
// rewrite, so the next run retries both. It returns the record's previous
// address, which is invalid when the record did not exist.
func (c *Client) SyncAAAA(
	ctx context.Context,
	zone, name string,
	addr netip.Addr,
	beforeRewrite func(previous netip.Addr) error,
) (netip.Addr, bool, error) {
	if !addr.Is6() || addr.Is4In6() {
		return netip.Addr{}, false, errors.New("AAAA content must be IPv6")
	}
	home := netip.PrefixFrom(addr, 64).Masked()
	return c.syncRecord(ctx, zone, name, "AAAA", addr, func(previous netip.Addr) bool {
		return previous.Is6() && netip.PrefixFrom(previous, 64).Masked() == home
	}, beforeRewrite)
}

func (c *Client) syncRecord(
	ctx context.Context,
	zone, name, kind string,
	addr netip.Addr,
	current func(previous netip.Addr) bool,
	beforeRewrite func(previous netip.Addr) error,
) (netip.Addr, bool, error) {
	id, err := c.zoneID(ctx, zone)
	if err != nil {
		return netip.Addr{}, false, err
	}
	path := "/zones/" + url.PathEscape(id) + "/dns_records"
	var records []record
	err = c.call(
		ctx,
		http.MethodGet,
		path,
		url.Values{"type": {kind}, "name": {name}},
		nil,
		&records,
	)
	if err != nil {
		return netip.Addr{}, false, err
	}
	desired := map[string]any{
		"type":    kind,
		"name":    name,
		"content": addr.String(),
		"proxied": false,
		"comment": comment,
	}
	switch len(records) {
	case 0:
		err = c.call(ctx, http.MethodPost, path, nil, desired, nil)
		return netip.Addr{}, err == nil, err
	case 1:
	default:
		return netip.Addr{}, false, fmt.Errorf(
			"found %d %s records named %s",
			len(records),
			kind,
			name,
		)
	}
	if records[0].ID == "" {
		return netip.Addr{}, false, fmt.Errorf("missing ID for %s record %s", kind, name)
	}
	previous, err := netip.ParseAddr(records[0].Content)
	if err != nil || previous.Is4() != addr.Is4() {
		return netip.Addr{}, false, fmt.Errorf("invalid content for %s record %s", kind, name)
	}
	if current(previous) {
		return previous, false, nil
	}
	if beforeRewrite != nil {
		if err := beforeRewrite(previous); err != nil {
			return previous, false, err
		}
	}
	err = c.call(ctx, http.MethodPatch, path+"/"+url.PathEscape(records[0].ID), nil, desired, nil)
	return previous, err == nil, err
}
