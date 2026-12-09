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
)

// DefaultAPI is Cloudflare's v4 API base URL.
const DefaultAPI = "https://api.cloudflare.com/client/v4"

const comment = "Managed by homeaddr"

// Client calls the Cloudflare API with a scoped API token.
type Client struct {
	HTTP  *http.Client
	Base  string
	Token string
}

type envelope struct {
	Success bool            `json:"success"`
	Errors  []apiError      `json:"errors"`
	Result  json.RawMessage `json:"result"`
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
	target := c.Base + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	var reply envelope
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&reply); err != nil {
		return fmt.Errorf("%s %s: HTTP %d, unreadable reply", method, path, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK || !reply.Success {
		return fmt.Errorf("%s %s: HTTP %d %v", method, path, resp.StatusCode, reply.Errors)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(reply.Result, out)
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
		url.Values{"type": {"AAAA"}, "name": {name}},
		nil,
		&records,
	)
	if err != nil {
		return netip.Addr{}, false, err
	}
	desired := map[string]any{
		"type":    "AAAA",
		"name":    name,
		"content": addr.String(),
		"proxied": false,
		"comment": comment,
	}
	switch len(records) {
	case 0:
		return netip.Addr{}, true, c.call(ctx, http.MethodPost, path, nil, desired, nil)
	case 1:
	default:
		return netip.Addr{}, false, fmt.Errorf("found %d AAAA records named %s", len(records), name)
	}
	previous, err := netip.ParseAddr(records[0].Content)
	if err == nil &&
		netip.PrefixFrom(previous, 64).Masked() == netip.PrefixFrom(addr, 64).Masked() {
		return previous, false, nil
	}
	if beforeRewrite != nil && previous.IsValid() {
		if err := beforeRewrite(previous); err != nil {
			return previous, false, err
		}
	}
	err = c.call(ctx, http.MethodPatch, path+"/"+url.PathEscape(records[0].ID), nil, desired, nil)
	return previous, err == nil, err
}
