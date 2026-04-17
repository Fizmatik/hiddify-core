package config

import (
	"fmt"
	"os"
	"strings"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"google.golang.org/protobuf/proto"
)

// loadRouteRulesFromFile reads the protobuf route rules file from the working directory.
func loadRouteRulesFromFile() ([]*Rule, error) {
	data, err := os.ReadFile("route_rule.proto")
	if err != nil {
		return nil, err
	}
	routeRule := &RouteRule{}
	if err := proto.Unmarshal(data, routeRule); err != nil {
		return nil, fmt.Errorf("failed to parse route rules: %w", err)
	}
	return routeRule.GetRules(), nil
}

// routeActionForOutbound returns a sing-box RuleAction for the given protobuf Outbound.
func routeActionForOutbound(out Outbound) option.RuleAction {
	outbound := OutboundMainDetour
	switch out {
	case Outbound_direct, Outbound_direct_with_fragment:
		outbound = OutboundDirectTag
	case Outbound_block:
		return option.RuleAction{
			Action: C.RuleActionTypeReject,
		}
	}
	return option.RuleAction{
		Action: C.RuleActionTypeRoute,
		RouteOptions: option.RouteActionOptions{
			Outbound: outbound,
		},
	}
}

// dnsActionForOutbound returns a sing-box DNSRuleAction for the given protobuf Outbound.
func dnsActionForOutbound(out Outbound, hopt *HiddifyOptions) option.DNSRuleAction {
	switch out {
	case Outbound_direct, Outbound_direct_with_fragment:
		return option.DNSRuleAction{
			Action: C.RuleActionTypeRoute,
			RouteOptions: option.DNSRouteActionOptions{
				Server:   DNSDirectTag,
				Strategy: hopt.DirectDnsDomainStrategy,
			},
		}
	case Outbound_block:
		var rejectRCode option.DNSRCode = 3 // NXDOMAIN
		return option.DNSRuleAction{
			Action: C.RuleActionTypePredefined,
			PredefinedOptions: option.DNSRouteActionPredefined{
				Rcode: &rejectRCode,
			},
		}
	default:
		return option.DNSRuleAction{
			Action: C.RuleActionTypeRoute,
			RouteOptions: option.DNSRouteActionOptions{
				Server: DNSRemoteTag,
			},
		}
	}
}

// buildRawRule populates a RawDefaultRule from a protobuf Rule.
func buildRawRule(rule *Rule) option.RawDefaultRule {
	raw := option.RawDefaultRule{}

	raw.Domain = rule.GetDomains()
	raw.DomainSuffix = rule.GetDomainSuffixes()
	raw.DomainKeyword = rule.GetDomainKeywords()
	raw.DomainRegex = rule.GetDomainRegexes()
	raw.IPCIDR = rule.GetIpCidrs()
	raw.SourceIPCIDR = rule.GetSourceIpCidrs()
	raw.PortRange = rule.GetPortRanges()
	raw.SourcePortRange = rule.GetSourcePortRanges()
	raw.PackageName = rule.GetPackageNames()
	raw.ProcessName = rule.GetProcessNames()
	raw.ProcessPath = rule.GetProcessPaths()

	switch rule.GetNetwork() {
	case Network_tcp:
		raw.Network = []string{"tcp"}
	case Network_udp:
		raw.Network = []string{"udp"}
	}

	for _, p := range rule.GetProtocols() {
		raw.Protocol = append(raw.Protocol, strings.ToLower(p.String()))
	}

	return raw
}

// hasDomainFields checks whether a rule has any domain-related fields.
func hasDomainFields(rule *Rule) bool {
	return len(rule.GetDomains()) > 0 ||
		len(rule.GetDomainSuffixes()) > 0 ||
		len(rule.GetDomainKeywords()) > 0 ||
		len(rule.GetDomainRegexes()) > 0
}

// applyCustomRouteRules loads user-defined route rules and appends them to the given slices.
func applyCustomRouteRules(routeRules *[]option.Rule, dnsRules *[]option.DefaultDNSRule, rulesets *[]option.RuleSet, hopt *HiddifyOptions) {
	rules, err := loadRouteRulesFromFile()
	if err != nil {
		return
	}

	for _, rule := range rules {
		if !rule.GetEnabled() {
			continue
		}

		// Handle rule sets (remote URLs)
		ruleSetTags := []string{}
		for i, rsURL := range rule.GetRuleSets() {
			tag := fmt.Sprintf("custom-rs-%d-%d", rule.GetListOrder(), i)
			*rulesets = append(*rulesets, option.RuleSet{
				Type:   C.RuleSetTypeRemote,
				Tag:    tag,
				Format: C.RuleSetFormatBinary,
				RemoteOptions: option.RemoteRuleSet{
					URL:            rsURL,
					UpdateInterval: badoption.Duration(24 * time.Hour),
				},
			})
			ruleSetTags = append(ruleSetTags, tag)
		}

		raw := buildRawRule(rule)
		raw.RuleSet = ruleSetTags

		singRule := option.DefaultRule{
			RawDefaultRule: raw,
			RuleAction:     routeActionForOutbound(rule.GetOutbound()),
		}

		if singRule.IsValid() {
			*routeRules = append(*routeRules, option.Rule{
				Type:           C.RuleTypeDefault,
				DefaultOptions: singRule,
			})
		}

		// DNS rules for domain-based entries
		if hasDomainFields(rule) {
			dnsRaw := option.RawDefaultDNSRule{
				Domain:        rule.GetDomains(),
				DomainSuffix:  rule.GetDomainSuffixes(),
				DomainKeyword: rule.GetDomainKeywords(),
				DomainRegex:   rule.GetDomainRegexes(),
			}

			dnsRule := option.DefaultDNSRule{
				RawDefaultDNSRule: dnsRaw,
				DNSRuleAction:    dnsActionForOutbound(rule.GetOutbound(), hopt),
			}

			if dnsRule.IsValid() {
				*dnsRules = append(*dnsRules, dnsRule)
			}
		}

		// DNS rules for rule sets
		if len(ruleSetTags) > 0 {
			rsDnsRule := option.DefaultDNSRule{
				RawDefaultDNSRule: option.RawDefaultDNSRule{
					RuleSet: ruleSetTags,
				},
				DNSRuleAction: dnsActionForOutbound(rule.GetOutbound(), hopt),
			}
			if rsDnsRule.IsValid() {
				*dnsRules = append(*dnsRules, rsDnsRule)
			}
		}
	}
}
