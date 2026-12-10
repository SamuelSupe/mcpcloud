package tencent

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net"
	"sort"
)

const tencentTargetsOperationName = "tencent.clb.describe_targets"

const tencentTargetHealthOperationName = "tencent.clb.describe_target_health"

func tencentTargetOperations() []provider.Operation {
	ops := []provider.Operation{}
	for _, name := range []string{tencentTargetsOperationName, tencentTargetHealthOperationName} {
		ops = append(ops, provider.Operation{Name: name, Provider: model.ProviderTencent, Service: "clb", Description: "List CLB target bindings or health; locally paginated; address-only targets use process-local opaque references; excludes addresses, domains and URLs; rejects unsupported function and Polaris targets", Parameters: shared.DetailParameters("load_balancer_id")})
	}
	return ops
}

// Address references remain stable within this server process, but change on restart.
// A random HMAC key prevents exposing raw addresses or plain address hashes.
var tencentTargetAddressKey = func() []byte {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}
	return key
}()

func tencentTargetIdentity(target tencentCLBTarget, health bool, scope tencentTargetCursor) (id, ref string) {
	id = target.InstanceId
	if health {
		id = target.TargetId
	}
	if id != "" && net.ParseIP(id) == nil {
		return id, id
	}
	addresses := []string{}
	if net.ParseIP(id) != nil {
		addresses = append(addresses, net.ParseIP(id).String())
	} else if health && net.ParseIP(target.IP) != nil {
		addresses = append(addresses, net.ParseIP(target.IP).String())
	} else {
		for _, ip := range target.PrivateIpAddresses {
			if parsed := net.ParseIP(ip); parsed != nil {
				addresses = append(addresses, parsed.String())
			}
		}
	}
	if len(addresses) == 0 {
		return "", ""
	}
	sort.Strings(addresses)
	data, _ := json.Marshal([]any{scope.Account, scope.Region, scope.LoadBalancer, addresses})
	mac := hmac.New(sha256.New, tencentTargetAddressKey)
	mac.Write(data)
	return "", "address-ref-" + hex.EncodeToString(mac.Sum(nil))
}

type tencentTargetCursor struct{ Profile, Account, Region, LoadBalancer, Operation, LastID string }

func decodeTencentTargetCursor(token string, scope tencentTargetCursor) (string, error) {
	if token == "" {
		return "", nil
	}
	var c tencentTargetCursor
	if !shared.DecodeJSONCursor(token, &c) || c.LastID == "" || c.Profile != scope.Profile || c.Account != scope.Account || c.Region != scope.Region || c.LoadBalancer != scope.LoadBalancer || c.Operation != scope.Operation {
		return "", &provider.Error{Code: "invalid_cursor", Operation: scope.Operation, Message: "target cursor does not match query scope"}
	}
	return c.LastID, nil
}

type tencentCLBTarget struct {
	IP                                        string
	PrivateIpAddresses                        []string
	InstanceId, TargetId, Type, TargetGroupId string
	Port, Weight                              *int
	HealthStatus                              *bool
	HealthStatusDetail, HealthStatusDetial    string
}

type tencentCLBTargetRule struct {
	LocationId                      string
	Targets                         []tencentCLBTarget
	FunctionTargets, PolarisTargets []json.RawMessage
}

type tencentCLBTargetListener struct {
	ListenerId, Protocol            string
	Port                            *int
	Targets                         []tencentCLBTarget
	Rules                           []tencentCLBTargetRule
	FunctionTargets, PolarisTargets []json.RawMessage
}

func (a *tencentAdapter) readCLBTargets(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	id, err := shared.RequireDetailParam(req, "load_balancer_id", false)
	if err != nil {
		return provider.Page{}, err
	}
	account, region, err := shared.ResolveDetailScope(a.profile, req.Region, req.Operation)
	if err != nil {
		return provider.Page{}, err
	}
	scope := tencentTargetCursor{Profile: a.name, Account: account, Region: region, LoadBalancer: id, Operation: req.Operation}
	if _, err := decodeTencentTargetCursor(req.PageToken, scope); err != nil {
		return provider.Page{}, err
	}
	action := "DescribeTargets"
	params := map[string]any{"LoadBalancerId": id}
	if req.Operation == tencentTargetHealthOperationName {
		action = "DescribeTargetHealth"
		params = map[string]any{"LoadBalancerIds": []string{id}}
	}
	body, err := a.sendTencentCommonRPC(ctx, "clb", "2018-03-17", action, region, req.Operation, params)
	if err != nil {
		return provider.Page{}, err
	}
	listeners, err := parseTencentCLBTargets(body, id, req.Operation)
	if err != nil {
		return provider.Page{}, err
	}
	return a.tencentTargetPage(listeners, req, scope)
}

func parseTencentCLBTargets(body []byte, id, operation string) ([]tencentCLBTargetListener, error) {
	bad := func(message string) ([]tencentCLBTargetListener, error) {
		return nil, &provider.Error{Code: "invalid_provider_response", Operation: operation, Message: message}
	}
	resp, err := decodeTencentResponseMap(body, operation, "Tencent CLB target request failed")
	if err != nil {
		return nil, err
	}
	if operation == tencentTargetHealthOperationName {
		var lbs []struct {
			LoadBalancerId string
			Listeners      []tencentCLBTargetListener
		}
		raw := resp["LoadBalancers"]
		if len(raw) == 0 || json.Unmarshal(raw, &lbs) != nil {
			return bad("missing or invalid CLB health list")
		}
		if len(lbs) == 0 {
			return nil, shared.DeepNotFound(operation, "load_balancer")
		}
		if len(lbs) != 1 || lbs[0].LoadBalancerId != id {
			return bad("CLB health response does not match requested instance")
		}
		return lbs[0].Listeners, nil
	}
	var listeners []tencentCLBTargetListener
	if json.Unmarshal(resp["Listeners"], &listeners) != nil {
		return bad("missing or invalid CLB target list")
	}
	return listeners, nil
}

func (a *tencentAdapter) tencentTargetPage(listeners []tencentCLBTargetListener, req provider.NativeRequest, scope tencentTargetCursor) (provider.Page, error) {
	last, err := decodeTencentTargetCursor(req.PageToken, scope)
	if err != nil {
		return provider.Page{}, err
	}
	rows := []map[string]any{}
	seen := map[string]bool{}
	bad := func(code, message string) error {
		return &provider.Error{Code: code, Operation: req.Operation, Message: message}
	}
	add := func(l tencentCLBTargetListener, location string, targets []tencentCLBTarget) error {
		for _, target := range targets {
			id, ref := tencentTargetIdentity(target, req.Operation == tencentTargetHealthOperationName, scope)
			if ref == "" {
				return bad("invalid_provider_response", "target identity missing")
			}
			if target.Port == nil || *target.Port < 1 || *target.Port > 65535 {
				return bad("invalid_provider_response", "target port missing or invalid")
			}
			keyData, _ := json.Marshal([]any{scope.LoadBalancer, l.ListenerId, location, ref, *target.Port, target.TargetGroupId})
			digest := sha256.Sum256(keyData)
			key := "clb-binding-" + hex.EncodeToString(digest[:])
			if seen[key] {
				return bad("invalid_provider_response", "duplicate target binding")
			}
			seen[key] = true
			row := shared.NewDeepDetailRow(a.Provider(), a.name, key, "", "clb", "QCS::CLB::TargetBinding", "network", "target_binding", scope.Region, scope.Account)
			attrs := row["attributes"].(map[string]any)
			attrs["load_balancer_id"] = scope.LoadBalancer
			attrs["listener_id"] = l.ListenerId
			if id != "" {
				attrs["target_id"] = id
			} else {
				attrs["target_ref"] = ref
			}
			attrs["target_port"] = *target.Port
			if location != "" {
				attrs["location_id"] = location
			}
			if l.Protocol != "" {
				attrs["protocol"] = l.Protocol
			}
			if l.Port != nil {
				attrs["listener_port"] = *l.Port
			}
			if target.Weight != nil {
				attrs["weight"] = *target.Weight
			}
			if target.Type != "" {
				attrs["target_type"] = target.Type
			}
			if target.TargetGroupId != "" {
				attrs["target_group_id"] = target.TargetGroupId
			}
			if req.Operation == tencentTargetHealthOperationName {
				row["state"] = "unknown"
				if target.HealthStatus != nil {
					attrs["healthy"] = *target.HealthStatus
					if *target.HealthStatus {
						row["state"] = "healthy"
					} else {
						row["state"] = "unhealthy"
					}
				}
				detail := target.HealthStatusDetail
				if detail == "" {
					detail = target.HealthStatusDetial
				}
				switch detail {
				case "Alive", "Dead", "Unknown", "Close":
					attrs["health_status_detail"] = detail
				}
			}
			rows = append(rows, row)
		}
		return nil
	}
	for _, l := range listeners {
		if l.ListenerId == "" {
			return provider.Page{}, bad("invalid_provider_response", "listener ID missing")
		}
		if len(l.FunctionTargets)+len(l.PolarisTargets) > 0 {
			return provider.Page{}, bad("unsupported_target_type", "function or Polaris targets are not supported")
		}
		if err := add(l, "", l.Targets); err != nil {
			return provider.Page{}, err
		}
		for _, rule := range l.Rules {
			if len(rule.FunctionTargets)+len(rule.PolarisTargets) > 0 {
				return provider.Page{}, bad("unsupported_target_type", "function or Polaris targets are not supported")
			}
			if err := add(l, rule.LocationId, rule.Targets); err != nil {
				return provider.Page{}, err
			}
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i]["id"].(string) < rows[j]["id"].(string) })
	limit := req.Limit
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	page := provider.Page{Rows: []map[string]any{}, Scanned: len(rows), Requests: 1}
	for _, row := range rows {
		if row["id"].(string) <= last {
			continue
		}
		if len(page.Rows) == limit {
			scope.LastID = page.Rows[len(page.Rows)-1]["id"].(string)
			page.NextToken = shared.EncodeJSONCursor(scope)
			break
		}
		page.Rows = append(page.Rows, row)
	}
	return page, nil
}
