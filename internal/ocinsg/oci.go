package ocinsg

import (
	"context"
	"errors"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/core"
)

// Credentials authenticate an OCI API user with its signing key.
type Credentials struct {
	Tenancy     string
	User        string
	Fingerprint string
	Region      string
	PrivateKey  string
}

// Group reaches one network security group through the OCI API.
type Group struct {
	client core.VirtualNetworkClient
	id     string
}

// NewGroup returns the API for the group with the given OCID.
func NewGroup(creds Credentials, id string) (*Group, error) {
	if id == "" {
		return nil, errors.New("network security group OCID is required")
	}
	provider := common.NewRawConfigurationProvider(
		creds.Tenancy, creds.User, creds.Region, creds.Fingerprint, creds.PrivateKey, nil,
	)
	client, err := core.NewVirtualNetworkClientWithConfigurationProvider(provider)
	if err != nil {
		return nil, err
	}
	return &Group{client: client, id: id}, nil
}

// List returns every rule in the group.
func (g *Group) List(ctx context.Context) ([]Rule, error) {
	var rules []Rule
	req := core.ListNetworkSecurityGroupSecurityRulesRequest{NetworkSecurityGroupId: &g.id}
	for {
		resp, err := g.client.ListNetworkSecurityGroupSecurityRules(ctx, req)
		if err != nil {
			return nil, err
		}
		for _, item := range resp.Items {
			rules = append(rules, fromOCI(item))
		}
		if resp.OpcNextPage == nil {
			return rules, nil
		}
		req.Page = resp.OpcNextPage
	}
}

// Add creates one rule.
func (g *Group) Add(ctx context.Context, rule Rule) error {
	_, err := g.client.AddNetworkSecurityGroupSecurityRules(
		ctx,
		core.AddNetworkSecurityGroupSecurityRulesRequest{
			NetworkSecurityGroupId: &g.id,
			SecurityRules: []core.AddSecurityRuleDetails{{
				Direction:   core.AddSecurityRuleDetailsDirectionIngress,
				Protocol:    new(rule.Protocol),
				Source:      new(rule.Source),
				SourceType:  core.AddSecurityRuleDetailsSourceTypeCidrBlock,
				IsStateless: new(rule.Stateless),
				Description: new(rule.Description),
				TcpOptions: &core.TcpOptions{DestinationPortRange: &core.PortRange{
					Min: new(rule.PortMin), Max: new(rule.PortMax),
				}},
			}},
		},
	)
	return err
}

// Remove deletes rules by ID.
func (g *Group) Remove(ctx context.Context, ids []string) error {
	_, err := g.client.RemoveNetworkSecurityGroupSecurityRules(
		ctx,
		core.RemoveNetworkSecurityGroupSecurityRulesRequest{
			NetworkSecurityGroupId: &g.id,
			SecurityRuleIds:        ids,
		},
	)
	return err
}

func fromOCI(item core.SecurityRule) Rule {
	rule := Rule{
		ID:          deref(item.Id),
		Ingress:     item.Direction == core.SecurityRuleDirectionIngress,
		Protocol:    deref(item.Protocol),
		Source:      deref(item.Source),
		CIDRSource:  item.SourceType == core.SecurityRuleSourceTypeCidrBlock,
		Stateless:   item.IsStateless != nil && *item.IsStateless,
		Description: deref(item.Description),
	}
	if opts := item.TcpOptions; opts != nil {
		if dst := opts.DestinationPortRange; dst != nil {
			rule.PortMin = derefInt(dst.Min)
			rule.PortMax = derefInt(dst.Max)
		}
		if src := opts.SourcePortRange; src != nil {
			rule.SourcePortsRestricted = derefInt(src.Min) > 1 || derefInt(src.Max) < 65535
		}
	}
	return rule
}

func deref(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func derefInt(value *int) int {
	if value == nil {
		return 0
	}
	return *value
}
