package alibaba

import (
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"slices"
	"strconv"
	"strings"
)

type ackListener struct {
	ID       string `json:"listener_id"`
	Protocol string `json:"protocol"`
	From     int    `json:"port_from"`
	To       int    `json:"port_to"`
	Status   string `json:"status,omitempty"`
}

func ackNLBListeners(e shared.ControlPlaneEvidence, signed alibabaGroupRuleClient, id string) ([]ackListener, error) {
	listeners := make([]ackListener, 0)
	seen := map[string]bool{}
	query := map[string]string{"LoadBalancerIds.1": id, "MaxResults": "100"}
	for {
		var page struct {
			NextToken string
			Listeners *[]struct {
				ListenerId, LoadBalancerId, RegionId, ListenerProtocol, ListenerStatus, StartPort, EndPort string
				ListenerPort                                                                               *int
			}
		}
		if err := ackRead(e, signed, "nlb", "2022-04-30", "ListListeners", query, &page); err != nil {
			return nil, err
		}
		if page.Listeners == nil {
			return nil, signed.target.InvalidResponse("NLB omitted the listener list")
		}
		for _, l := range *page.Listeners {
			if l.RegionId != signed.target.Region || l.LoadBalancerId != id || !shared.CloudRegionPattern.MatchString(l.ListenerId) {
				return nil, signed.target.InvalidResponse("NLB returned another endpoint's listener")
			}
			switch l.ListenerProtocol {
			case "UDP", "GENEVE":
				continue
			case "TCP", "TCPSSL":
			default:
				return nil, signed.target.InvalidResponse("unknown NLB listener protocol")
			}
			from, to := 0, 0
			if l.ListenerPort != nil {
				from, to = *l.ListenerPort, *l.ListenerPort
			}
			if from == 0 {
				var ok bool
				from, to, ok = shared.NetworkPortSpan(l.StartPort + "-" + l.EndPort)
				if !ok {
					return nil, signed.target.InvalidResponse("incomplete NLB listener port range")
				}
			}
			if from < 1 || to > 65535 {
				return nil, signed.target.InvalidResponse("invalid NLB listener port")
			}
			listeners = append(listeners, ackListener{l.ListenerId, l.ListenerProtocol, from, to, l.ListenerStatus})
		}
		if page.NextToken == "" {
			return listeners, nil
		}
		if seen[page.NextToken] {
			return nil, signed.target.InvalidResponse("repeated NLB listener cursor")
		}
		query["NextToken"], seen[page.NextToken] = page.NextToken, true
	}
}

func ackNLBAccess(e shared.ControlPlaneEvidence, signed alibabaGroupRuleClient, id string) (map[string]any, error) {
	var lb struct {
		LoadBalancerId, RegionId string
		SecurityGroupIds         *[]string
	}
	if err := ackRead(e, signed, "nlb", "2022-04-30", "GetLoadBalancerAttribute", map[string]string{"LoadBalancerId": id}, &lb); err != nil {
		return nil, err
	}
	if lb.LoadBalancerId != id || lb.RegionId != signed.target.Region || lb.SecurityGroupIds == nil {
		return nil, signed.target.InvalidResponse("NLB did not confirm the endpoint's regional security groups")
	}
	listeners, err := ackNLBListeners(e, signed, id)
	if err != nil {
		return nil, err
	}
	groups := make([]map[string]any, 0, len(*lb.SecurityGroupIds))
	for _, group := range *lb.SecurityGroupIds {
		if !strings.HasPrefix(group, "sg-") || !shared.CloudRegionPattern.MatchString(group) {
			return nil, signed.target.InvalidResponse("invalid endpoint security group")
		}
		rules := make([]map[string]any, 0)
		seen := map[string]bool{}
		for token := ""; ; {
			if err := e.Available(1); err != nil {
				return nil, err
			}
			e.Page.Requests++
			p, err := signed.Rules(e.Ctx, group, token, 100)
			if err != nil {
				return nil, err
			}
			if p.Incomplete != nil {
				return nil, p.Incomplete
			}
			for _, r := range p.Rows {
				at := r["attributes"].(map[string]any)
				if at["direction"] == "ingress" && (at["protocol"] == "tcp" || at["protocol"] == "all") {
					from, hasFrom := at["port_from"].(int)
					to, hasTo := at["port_to"].(int)
					// A port-list reference cannot be discarded using the numeric ranges.
					if !hasFrom || !hasTo || at["port_list_id"] != nil || slices.ContainsFunc(listeners, func(l ackListener) bool { return l.To >= from && l.From <= to }) {
						rules = append(rules, at)
					}
				}
			}
			token = p.NextToken
			if token == "" {
				break
			}
			if seen[token] {
				return nil, signed.target.InvalidResponse("repeated NLB security group cursor")
			}
			seen[token] = true
		}
		groups = append(groups, map[string]any{"group_id": group, "tcp_ingress_rules": rules})
	}
	return map[string]any{"load_balancer_id": id, "tcp_listeners": listeners, "security_groups": groups}, nil
}

func ackCLBAccess(e shared.ControlPlaneEvidence, signed alibabaGroupRuleClient, id string) (map[string]any, error) {
	const version = "2014-05-15"
	var listener struct {
		LoadBalancerId, AclStatus, AclType, AclId string
		ListenerPort                              int
		AclIds                                    struct{ AclId []string }
	}
	if err := ackRead(e, signed, "slb", version, "DescribeLoadBalancerTCPListenerAttribute", map[string]string{"LoadBalancerId": id, "ListenerPort": "6443"}, &listener); err != nil {
		return nil, err
	}
	if listener.LoadBalancerId != id || listener.ListenerPort != 6443 {
		return nil, signed.target.InvalidResponse("CLB did not confirm the API server listener")
	}
	row := map[string]any{"load_balancer_id": id, "listener_port": 6443}
	if listener.AclStatus == "off" {
		row["acl_enabled"] = false
		return row, nil
	}
	if listener.AclStatus != "on" || (listener.AclType != "white" && listener.AclType != "black") {
		return nil, signed.target.InvalidResponse("unknown CLB listener ACL configuration")
	}
	ids := listener.AclIds.AclId
	if listener.AclId != "" && !slices.Contains(ids, listener.AclId) {
		ids = append(ids, listener.AclId)
	}
	if len(ids) == 0 {
		return nil, signed.target.InvalidResponse("missing CLB listener ACL binding")
	}
	lists := make([]map[string]any, 0, len(ids))
	for _, acl := range ids {
		if !strings.HasPrefix(acl, "acl-") || !shared.CloudRegionPattern.MatchString(acl) {
			return nil, signed.target.InvalidResponse("invalid CLB ACL ID")
		}
		cidrs := make([]string, 0)
		seen := map[string]bool{}
		total := -1
		for page := 1; ; page++ {
			var data struct {
				AclId         string
				TotalAclEntry *int
				AclEntrys     struct {
					AclEntry *[]struct{ AclEntryIP string }
				}
			}
			if err := ackRead(e, signed, "slb", version, "DescribeAccessControlListAttribute", map[string]string{"AclId": acl, "Page": strconv.Itoa(page), "PageSize": "50"}, &data); err != nil {
				return nil, err
			}
			if data.AclId != acl || data.TotalAclEntry == nil || data.AclEntrys.AclEntry == nil || *data.TotalAclEntry < 0 || (total >= 0 && total != *data.TotalAclEntry) {
				return nil, signed.target.InvalidResponse("incomplete or inconsistent CLB ACL")
			}
			total = *data.TotalAclEntry
			for _, entry := range *data.AclEntrys.AclEntry {
				networks, ok := shared.NetworkCIDRs(entry.AclEntryIP)
				if !ok || len(networks) != 1 || seen[networks[0]] {
					return nil, signed.target.InvalidResponse("invalid or repeated ACL source")
				}
				seen[networks[0]] = true
				cidrs = append(cidrs, networks[0])
			}
			if len(cidrs) == total {
				break
			}
			if len(cidrs) > total || len(*data.AclEntrys.AclEntry) == 0 {
				return nil, signed.target.InvalidResponse("inconsistent CLB ACL entry count")
			}
		}
		lists = append(lists, map[string]any{"acl_id": acl, "source_cidrs": cidrs})
	}
	row["acl_enabled"], row["acl_type"], row["access_lists"] = true, listener.AclType, lists
	return row, nil
}
