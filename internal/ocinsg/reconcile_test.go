package ocinsg

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"

	"github.com/oracle/oci-go-sdk/v65/core"
)

type fake struct {
	rules      []Rule
	calls      []string
	next       int
	failAdd    bool
	failRemove bool
	lost       bool
}

func (f *fake) List(context.Context) ([]Rule, error) {
	f.calls = append(f.calls, "list")
	return append([]Rule(nil), f.rules...), nil
}

func (f *fake) Add(_ context.Context, rule Rule) error {
	f.calls = append(f.calls, "add")
	if f.failAdd {
		return errors.New("denied")
	}
	if !f.lost {
		f.next++
		rule.ID = fmt.Sprintf("new-%d", f.next)
		f.rules = append(f.rules, rule)
	}
	return nil
}

func (f *fake) Remove(_ context.Context, ids []string) error {
	f.calls = append(f.calls, fmt.Sprint("remove", ids))
	if f.failRemove {
		return errors.New("remove denied")
	}
	var kept []Rule
	for _, rule := range f.rules {
		drop := false
		for _, id := range ids {
			drop = drop || rule.ID == id
		}
		if !drop {
			kept = append(kept, rule)
		}
	}
	f.rules = kept
	return nil
}

var home = netip.MustParseAddr("198.41.0.4")

func rule(id, source string) Rule {
	r := Desired(netip.MustParseAddr(source), 22, "x")
	r.ID = id
	return r
}

func TestReconcileReplacesTheOldAddressAfterAddingTheNew(t *testing.T) {
	api := &fake{rules: []Rule{rule("old", "198.41.0.9")}}
	changed, err := Reconcile(t.Context(), api, Desired(home, 22, "homeaddr"))
	if err != nil || !changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	want := []string{"list", "add", "list", "remove[old]", "list"}
	if fmt.Sprint(api.calls) != fmt.Sprint(want) {
		t.Fatalf("calls %v, want %v", api.calls, want)
	}
	if len(api.rules) != 1 || api.rules[0].Source != "198.41.0.4/32" {
		t.Fatalf("rules %+v", api.rules)
	}
}

func TestReconcileLeavesAMatchingGroupAlone(t *testing.T) {
	api := &fake{rules: []Rule{rule("cur", "198.41.0.4")}}
	changed, err := Reconcile(t.Context(), api, Desired(home, 22, "homeaddr"))
	if err != nil || changed || fmt.Sprint(api.calls) != "[list list]" {
		t.Fatalf("changed=%v err=%v calls=%v", changed, err, api.calls)
	}
}

func TestReconcileReplacesARuleWithRestrictedSourcePorts(t *testing.T) {
	want := Desired(home, 22, "homeaddr")
	item := core.SecurityRule{
		Id:         new("limited"),
		Direction:  core.SecurityRuleDirectionIngress,
		Protocol:   new(want.Protocol),
		Source:     new(want.Source),
		SourceType: core.SecurityRuleSourceTypeCidrBlock,
		TcpOptions: &core.TcpOptions{
			DestinationPortRange: &core.PortRange{Min: new(want.PortMin), Max: new(want.PortMax)},
			SourcePortRange:      &core.PortRange{Min: new(5000), Max: new(5010)},
		},
	}
	api := &fake{rules: []Rule{fromOCI(item)}}
	changed, err := Reconcile(t.Context(), api, want)
	if err != nil || !changed || len(api.rules) != 1 || api.rules[0].ID != "new-1" {
		t.Fatalf("changed=%v err=%v calls=%v", changed, err, api.calls)
	}
	for _, ports := range []*core.PortRange{nil, {Min: new(1), Max: new(65535)}} {
		item.TcpOptions.SourcePortRange = ports
		if !matches(fromOCI(item), want) {
			t.Fatal("unrestricted source ports should match")
		}
	}
}

func TestReconcileRemovesDuplicatesAndForeignRules(t *testing.T) {
	foreign := rule("wide", "198.41.0.4")
	foreign.Source = "0.0.0.0/0"
	stateless := rule("sl", "198.41.0.4")
	stateless.Stateless = true
	api := &fake{
		rules: []Rule{rule("a", "198.41.0.4"), rule("b", "198.41.0.4"), foreign, stateless},
	}
	changed, err := Reconcile(t.Context(), api, Desired(home, 22, "homeaddr"))
	if err != nil || !changed || len(api.rules) != 1 || api.rules[0].ID != "a" {
		t.Fatalf("changed=%v err=%v rules=%+v", changed, err, api.rules)
	}
}

func TestReconcileKeepsTheOldRuleWhenTheAddFails(t *testing.T) {
	api := &fake{rules: []Rule{rule("old", "198.41.0.9")}, failAdd: true}
	if _, err := Reconcile(t.Context(), api, Desired(home, 22, "homeaddr")); err == nil {
		t.Fatal("reported success")
	}
	if len(api.rules) != 1 || api.rules[0].ID != "old" {
		t.Fatalf("old rule removed: %+v", api.rules)
	}
}

func TestReconcileKeepsTheOldRuleUntilTheAddIsVisible(t *testing.T) {
	api := &fake{rules: []Rule{rule("old", "198.51.100.8")}, lost: true}
	want := Desired(home, 22, "homeaddr")
	if _, err := Reconcile(t.Context(), api, want); err == nil {
		t.Fatal("accepted a missing replacement")
	}
	if len(api.rules) != 1 || api.rules[0].ID != "old" {
		t.Fatalf("lost the old rule: calls=%v", api.calls)
	}

	api.lost = false
	changed, err := Reconcile(t.Context(), api, want)
	if err != nil || !changed || len(api.rules) != 1 || !matches(api.rules[0], want) {
		t.Fatalf("retry changed=%v err=%v calls=%v", changed, err, api.calls)
	}
}

func TestReconcileVerifiesTheResult(t *testing.T) {
	api := &fake{lost: true}
	if _, err := Reconcile(t.Context(), api, Desired(home, 22, "homeaddr")); err == nil {
		t.Fatal("accepted a group without the desired rule")
	}
}

func TestReconcileRetriesOnlyTheFailedCleanup(t *testing.T) {
	api := &fake{rules: []Rule{rule("old", "198.51.100.8")}, failRemove: true}
	want := Desired(home, 22, "homeaddr")
	for _, wantChanged := range []bool{true, false} {
		changed, err := Reconcile(t.Context(), api, want)
		if err == nil || changed != wantChanged || len(api.rules) != 2 {
			t.Fatalf("changed=%v want=%v err=%v calls=%v", changed, wantChanged, err, api.calls)
		}
	}

	api.failRemove = false
	changed, err := Reconcile(t.Context(), api, want)
	if err != nil || !changed || len(api.rules) != 1 || api.rules[0].ID != "new-1" {
		t.Fatalf("retry changed=%v err=%v calls=%v", changed, err, api.calls)
	}
}

func TestDesiredRejectsInvalidRules(t *testing.T) {
	for _, want := range []Rule{{}, Desired(home, 0, ""), Desired(home, 70000, "")} {
		if _, err := Reconcile(t.Context(), &fake{}, want); err == nil {
			t.Errorf("accepted %+v", want)
		}
	}
}
