package tencent

import (
	"context"
	"encoding/json"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"sort"
)

const tencentListenersOperationName = "tencent.clb.describe_listeners"

func tencentListenersOperation() provider.Operation {
	return provider.Operation{Name: tencentListenersOperationName, Provider: model.ProviderTencent, Service: "clb", Description: "List CLB listener metadata; locally paginated by listener ID; excludes rules, certificates and addresses", Parameters: shared.DetailParameters("load_balancer_id")}
}

type tencentListenerCursor struct{ Profile, Account, Region, LoadBalancer, LastID string }

func decodeTencentListenerCursor(token string, scope tencentListenerCursor) (string, error) {
	if token == "" {
		return "", nil
	}
	var c tencentListenerCursor
	if !shared.DecodeJSONCursor(token, &c) || c.LastID == "" || c.Profile != scope.Profile || c.Account != scope.Account || c.Region != scope.Region || c.LoadBalancer != scope.LoadBalancer {
		return "", &provider.Error{Code: "invalid_cursor", Operation: tencentListenersOperationName, Message: "listener cursor does not match query scope"}
	}
	return c.LastID, nil
}

func (a *tencentAdapter) readCLBListeners(ctx context.Context, req provider.NativeRequest, s tencentVPCSpec) (provider.Page, error) {
	id, err := shared.RequireDetailParam(req, s.param, false)
	if err != nil {
		return provider.Page{}, err
	}
	account, region, err := shared.ResolveDetailScope(a.profile, req.Region, req.Operation)
	if err != nil {
		return provider.Page{}, err
	}
	if _, err := decodeTencentListenerCursor(req.PageToken, tencentListenerCursor{Profile: a.name, Account: account, Region: region, LoadBalancer: id}); err != nil {
		return provider.Page{}, err
	}
	body, err := a.sendTencentCommonRPC(ctx, "clb", "2018-03-17", "DescribeListeners", region, req.Operation, map[string]any{"LoadBalancerId": id})
	if err != nil {
		return provider.Page{}, err
	}
	resp, err := decodeTencentResponseMap(body, req.Operation, "")
	if err != nil {
		return provider.Page{}, err
	}
	var resources []map[string]any
	if err := json.Unmarshal(resp["Listeners"], &resources); err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: req.Operation, Message: "missing or invalid CLB resource list"}
	}
	return a.tencentListenerPage(resources, req, id, region, account)
}

func (a *tencentAdapter) tencentListenerPage(resources []map[string]any, req provider.NativeRequest, id, region, account string) (provider.Page, error) {
	scope := tencentListenerCursor{Profile: a.name, Account: account, Region: region, LoadBalancer: id}
	last, err := decodeTencentListenerCursor(req.PageToken, scope)
	if err != nil {
		return provider.Page{}, err
	}
	byID := map[string]map[string]any{}
	ids := []string{}
	for _, d := range resources {
		key, ok := d["ListenerId"].(string)
		if !ok || key == "" {
			return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: req.Operation, Message: "listener ID missing"}
		}
		if _, ok := byID[key]; ok {
			return provider.Page{}, &provider.Error{Code: "invalid_provider_response", Operation: req.Operation, Message: "duplicate listener ID"}
		}
		byID[key] = d
		if key > last {
			ids = append(ids, key)
		}
	}
	sort.Strings(ids)
	limit := req.Limit
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	page := provider.Page{Rows: []map[string]any{}, Scanned: len(resources), Requests: 1}
	count := min(len(ids), limit)
	for _, key := range ids[:count] {
		d := byID[key]
		name, _ := d["ListenerName"].(string)
		row := shared.NewDeepDetailRow(a.Provider(), a.name, key, name, "clb", "QCS::CLB::Listener", "network", "listener", region, account)
		attrs := row["attributes"].(map[string]any)
		attrs["load_balancer_id"] = id
		shared.CopyScalarAttrs(attrs, d, map[string]string{"Protocol": "protocol", "Port": "port", "EndPort": "end_port", "Scheduler": "scheduler", "SessionExpireTime": "session_expire_seconds", "SniSwitch": "sni_switch", "TargetType": "target_type"})
		page.Rows = append(page.Rows, row)
	}
	if len(ids) > count {
		scope.LastID = ids[count-1]
		page.NextToken = shared.EncodeJSONCursor(scope)
	}
	return page, nil
}
