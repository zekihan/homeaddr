// Package ocinsg keeps an OCI network security group's only rule pointed at
// the home address: ingress TCP to one port from a single /32.
package ocinsg

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
)

// Rule is the part of an OCI security rule that reconciliation compares.
type Rule struct {
	ID                    string
	Ingress               bool
	Protocol              string
	Source                string
	CIDRSource            bool
	PortMin               int
	PortMax               int
	SourcePortsRestricted bool
	Stateless             bool
	Description           string
}

// Rules is the NSG API surface the reconciler needs.
type Rules interface {
	List(ctx context.Context) ([]Rule, error)
	Add(ctx context.Context, rule Rule) error
	Remove(ctx context.Context, ids []string) error
}

const tcp = "6"

// Desired is the one rule the group should hold.
func Desired(addr netip.Addr, port int, description string) Rule {
	return Rule{
		Ingress:     true,
		Protocol:    tcp,
		Source:      netip.PrefixFrom(addr, addr.BitLen()).String(),
		CIDRSource:  true,
		PortMin:     port,
		PortMax:     port,
		Description: description,
	}
}

func matches(rule, want Rule) bool {
	return rule.Ingress == want.Ingress && rule.Protocol == want.Protocol &&
		rule.Source == want.Source && rule.CIDRSource == want.CIDRSource &&
		rule.PortMin == want.PortMin && rule.PortMax == want.PortMax &&
		rule.SourcePortsRestricted == want.SourcePortsRestricted &&
		rule.Stateless == want.Stateless
}

func compare(rules []Rule, want Rule) (bool, []string) {
	var kept bool
	var stale []string
	for _, rule := range rules {
		if !kept && matches(rule, want) {
			kept = true
			continue
		}
		stale = append(stale, rule.ID)
	}
	return kept, stale
}

// Reconcile verifies that the desired rule is present before removing any
// other, then rereads the group to verify the result.
// The group must be dedicated to this rule: every other rule is removed.
func Reconcile(ctx context.Context, api Rules, want Rule) (bool, error) {
	if !want.Ingress || want.Source == "" || want.PortMin < 1 || want.PortMax > 65535 {
		return false, errors.New("invalid desired rule")
	}
	rules, err := api.List(ctx)
	if err != nil {
		return false, fmt.Errorf("list rules: %w", err)
	}
	kept, stale := compare(rules, want)
	changed := false
	if !kept {
		if err := api.Add(ctx, want); err != nil {
			return false, fmt.Errorf("add rule: %w", err)
		}
		changed = true
		rules, err = api.List(ctx)
		if err != nil {
			return true, fmt.Errorf("verify added rule: %w", err)
		}
		kept, stale = compare(rules, want)
		if !kept {
			return true, errors.New("desired rule missing after add")
		}
		if len(stale) == 0 {
			return true, nil
		}
	}
	if len(stale) > 0 {
		if err := api.Remove(ctx, stale); err != nil {
			return changed, fmt.Errorf("remove stale rules: %w", err)
		}
		changed = true
	}
	rules, err = api.List(ctx)
	if err != nil {
		return changed, fmt.Errorf("verify rules: %w", err)
	}
	if len(rules) != 1 || !matches(rules[0], want) {
		return changed, fmt.Errorf(
			"group holds %d rules after reconcile, want only %s",
			len(rules),
			want.Source,
		)
	}
	return changed, nil
}
