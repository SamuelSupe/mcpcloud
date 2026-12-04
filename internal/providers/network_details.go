package providers

import (
	"context"
	"fmt"
	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var azureNetworkTypes = map[string]string{
	"azure.network.security_groups.get":     "networkSecurityGroups",
	"azure.network.load_balancers.get":      "loadBalancers",
	"azure.network.virtual_networks.get":    "virtualNetworks",
	"azure.network.nat_gateways.get":        "natGateways",
	"azure.network.network_interfaces.get":  "networkInterfaces",
	"azure.network.public_ip_addresses.get": "publicIPAddresses",
	"azure.network.route_tables.get":        "routeTables",
}
var gcpNetworkTypes = map[string]string{
	"gcp.compute.firewalls.get":               "global/firewalls",
	"gcp.compute.networks.get":                "global/networks",
	"gcp.compute.subnetworks.get":             "subnetworks",
	"gcp.compute.routers.get":                 "routers",
	"gcp.compute.backend_services.get":        "backendServices",
	"gcp.compute.global_backend_services.get": "global/backendServices",
	"gcp.compute.forwarding_rules.get":        "forwardingRules",
	"gcp.compute.global_forwarding_rules.get": "global/forwardingRules",
	"gcp.compute.routes.get":                  "global/routes",
	"gcp.compute.addresses.get":               "addresses",
	"gcp.compute.global_addresses.get":        "global/addresses",
	gcpEffectiveFirewallsOperation:            "global/networks",
	gcpRegionalFirewallsOperation:             "firewallPolicies",
}

const gcpEffectiveFirewallsOperation = "gcp.compute.networks.get_effective_firewalls"
const gcpRegionalFirewallsOperation = "gcp.compute.region_network_firewall_policies.get_effective_firewalls"

func init() {
	for op := range azureNetworkTypes {
		deepDetailCatalog[model.ProviderAzure] = append(deepDetailCatalog[model.ProviderAzure], deepDetailSpec{operation: op, service: "network", domain: "network", kind: "network", description: "Read fixed Azure network resource topology without secrets", parameters: detailParameters("subscription_id", "resource_group", "name"), required: []string{"subscription_id", "resource_group", "name"}})
	}
	for op, typ := range gcpNetworkTypes {
		keys := []string{"project_id", "name"}
		if !strings.HasPrefix(typ, "global/") {
			keys = append(keys, "location")
		}
		description := "Read fixed GCP network resource topology without secrets"
		if op == gcpEffectiveFirewallsOperation {
			description = "Read effective VPC firewall and attached policy evidence for one GCP network"
		}
		if op == gcpRegionalFirewallsOperation {
			description = "Read effective policies for one GCP VPC in one region"
		}
		deepDetailCatalog[model.ProviderGCP] = append(deepDetailCatalog[model.ProviderGCP], deepDetailSpec{operation: op, service: "compute", domain: "network", kind: "network", description: description, parameters: detailParameters(keys...), required: keys})
	}
}

// Explicit field allowlist; do not forward descriptions, metadata, credentials,
// arbitrary properties or object bodies from cloud responses.
var topologyFields = map[string]bool{}

func init() {
	for _, key := range strings.Fields("networkInterfaces ipConfigurations ipConfiguration privateIPAddressVersion publicIPAddressVersion publicIPAllocationMethod publicIPPrefix virtualMachine publicIPAddress routes nextHopType nextHopIpAddress disableBgpRoutePropagation destRange nextHopGateway nextHopInstance nextHopIp nextHopNetwork nextHopPeering nextHopVpnTunnel nextHopIlb routeType routeStatus address addressType users target") {
		topologyFields[key] = true
	}
	for _, key := range strings.Fields("securityRules defaultSecurityRules priority direction access sourcePortRange destinationPortRange sourceAddressPrefix destinationAddressPrefix sourcePortRanges destinationPortRanges sourceAddressPrefixes destinationAddressPrefixes sourceApplicationSecurityGroups destinationApplicationSecurityGroups allowed denied sourceTags targetTags sourceServiceAccounts targetServiceAccounts disabled") {
		topologyFields[key] = true
	}
	for _, key := range strings.Fields("id name location region selfLink kind properties provisioningState frontendIPConfigurations backendAddressPools loadBalancingRules probes inboundNatRules backendIPConfigurations loadBalancerBackendAddresses frontendIPConfiguration backendAddressPool probe publicIPAddress privateIPAddress privateIPAllocationMethod subnet networkSecurityGroup routeTable natGateway addressSpace addressPrefixes addressPrefix subnets publicIpAddresses publicIpPrefixes idleTimeoutInMinutes protocol frontendPort backendPort port enableFloatingIP loadDistribution requestPath intervalInSeconds numberOfProbes ipAddress virtualNetwork backendAddressPools network subnetwork sourceIpRanges destinationIpRanges sourceRanges destinationRanges IPAddress IPProtocol ports portRange backendService healthChecks backends group balancingMode capacityScaler maxUtilization sessionAffinity loadBalancingScheme timeoutSec namedPorts nats natIpAllocateOption natIps sourceSubnetworkIpRangesToNat subnetworks sourceIpRangesToNat secondaryIpRangeNames enableDynamicPortAllocation minPortsPerVm maxPortsPerVm enableEndpointIndependentMapping logConfig enable filter routerInterfaces interfaces ipCidrRange secondaryIpRanges rangeName enableFlowLogs privateIpGoogleAccess routingConfig routingMode autoCreateSubnetworks mtu BGP bgp asn advertisedIpRanges range advertisedGroups advertiseMode") {
		topologyFields[key] = true
	}
}

func safeTopology(value any) any {
	return selectNetworkFields(value, topologyFields)
}

func selectNetworkFields(value any, fields map[string]bool) any {
	switch v := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for key, item := range v {
			if fields[key] {
				out[key] = selectNetworkFields(item, fields)
			}
		}
		return out
	case []any:
		out := make([]any, 0, len(v))
		for _, item := range v {
			out = append(out, selectNetworkFields(item, fields))
		}
		return out
	case string, bool, float64, nil:
		return v
	default:
		return nil
	}
}

var gcpEffectiveFirewallFields = func() map[string]bool {
	fields := map[string]bool{}
	for _, field := range strings.Fields(`firewalls firewallPolicys id name shortName displayName selfLink parent type network region associations attachmentTarget
		rules priority direction disabled action enabled enableLogging allowed denied IPProtocol ipProtocol ports sourceRanges destinationRanges sourceTags targetTags
		sourceServiceAccounts targetServiceAccounts targetResources targetSecureTags state match layer4Configs srcIpRanges destIpRanges srcSecureTags
		srcAddressGroups destAddressGroups srcFqdns destFqdns srcRegionCodes destRegionCodes srcThreatIntelligences destThreatIntelligences
		srcNetworkType destNetworkType srcNetworkContext destNetworkContext srcNetworks securityProfileGroup tlsInspect`) {
		fields[field] = true
	}
	return fields
}()

func networkDetailRow(cloud model.Provider, profile, scope, region, typ string, detail map[string]any) map[string]any {
	id := stringValue(detail["id"])
	if cloud == model.ProviderGCP {
		id = stringValue(detail["selfLink"])
	}
	row := baseRow(cloud, profile, id, stringValue(detail["name"]), "network", typ, region, scope, time.Now())
	row["domain"] = "network"
	row["kind"] = "network"
	if strings.Contains(strings.ToLower(typ), "securitygroups") || strings.Contains(strings.ToLower(typ), "firewalls") {
		row["kind"] = "security_group"
	}
	if strings.HasSuffix(typ, "networkInterfaces") {
		row["kind"] = "network_interface"
	}
	if strings.HasSuffix(typ, "publicIPAddresses") || strings.HasSuffix(typ, "/addresses") {
		row["kind"] = "public_ip"
	}
	if strings.Contains(strings.ToLower(typ), "subnetwork") {
		row["kind"] = "subnet"
	}
	if strings.Contains(strings.ToLower(typ), "loadbalancer") || strings.Contains(strings.ToLower(typ), "backendservice") || strings.Contains(strings.ToLower(typ), "forwardingrule") {
		row["kind"] = "load_balancer"
	}
	row["attributes"].(map[string]any)["topology"] = safeTopology(detail)
	return row
}

func (a *azureAdapter) readNetworkDetail(ctx context.Context, req provider.NativeRequest, spec deepDetailSpec) (provider.Page, error) {
	if err := validateDeepDetailRequest(spec, req); err != nil {
		return provider.Page{}, err
	}
	subRaw, err := nativeIdentifier(req.Params, "subscription_id")
	if err != nil {
		return provider.Page{}, err
	}
	sub, err := exactDetailScope(a.profile.Scopes.Subscriptions, subRaw, spec.operation, "subscription_id")
	if err != nil {
		return provider.Page{}, err
	}
	rg, err := nativeIdentifier(req.Params, "resource_group")
	if err != nil {
		return provider.Page{}, err
	}
	name, err := nativeIdentifier(req.Params, "name")
	if err != nil {
		return provider.Page{}, err
	}
	typ, ok := azureNetworkTypes[spec.operation]
	if !ok {
		return provider.Page{}, fmt.Errorf("unregistered network operation")
	}
	token, err := a.accessToken(ctx, spec.operation)
	if err != nil {
		return provider.Page{}, err
	}
	resourceID := "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.Network/" + typ + "/" + name
	endpoint := "https://management.azure.com/subscriptions/" + url.PathEscape(sub) + "/resourceGroups/" + url.PathEscape(rg) + "/providers/Microsoft.Network/" + typ + "/" + url.PathEscape(name) + "?api-version=2024-05-01"
	detail := map[string]any{}
	if err := azureDetailGET(ctx, endpoint, token, spec.operation, &detail); err != nil {
		return provider.Page{}, err
	}
	if stringValue(detail["id"]) == "" {
		return provider.Page{}, deepNotFound(spec.operation, spec.kind)
	}
	if !strings.EqualFold(stringValue(detail["id"]), resourceID) {
		return provider.Page{Requests: 1}, invalidDatabaseResponse(spec.operation, "ARM returned network evidence outside the selected resource")
	}
	region, err := verifyDetailRegion(stringValue(detail["location"]), req.Region, a.profile.Regions, spec.operation)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	return oneDeepDetailPage(networkDetailRow(a.Provider(), a.name, sub, region, "Microsoft.Network/"+typ, detail)), nil
}

func (a *gcpAdapter) readNetworkDetail(ctx context.Context, req provider.NativeRequest, spec deepDetailSpec) (provider.Page, error) {
	if err := validateDeepDetailRequest(spec, req); err != nil {
		return provider.Page{}, err
	}
	projectRaw, err := nativeIdentifier(req.Params, "project_id")
	if err != nil {
		return provider.Page{}, err
	}
	configured := append([]string(nil), a.profile.Scopes.Projects...)
	if scope := a.profile.Options["asset_scope"]; strings.HasPrefix(scope, "projects/") {
		configured = append(configured, scopeTail(scope))
	}
	project, err := exactDetailScope(configured, projectRaw, spec.operation, "project_id")
	if err != nil {
		return provider.Page{}, err
	}
	name, err := nativeIdentifier(req.Params, "name")
	if err != nil {
		return provider.Page{}, err
	}
	typ, ok := gcpNetworkTypes[spec.operation]
	if !ok {
		return provider.Page{}, fmt.Errorf("unregistered network operation")
	}
	region := "global"
	path := typ
	if !strings.HasPrefix(typ, "global/") {
		region, err = nativeIdentifier(req.Params, "location")
		if err != nil {
			return provider.Page{}, err
		}
		if !cloudRegionPattern.MatchString(region) {
			return provider.Page{}, deepParameterError(spec.operation, fmt.Errorf("invalid location"))
		}
		if _, err := verifyDetailRegion(region, req.Region, a.profile.Regions, spec.operation); err != nil {
			return provider.Page{}, err
		}
		path = "regions/" + url.PathEscape(region) + "/" + typ
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, err
	}
	detail := map[string]any{}
	endpoint := "https://compute.googleapis.com/compute/v1/projects/" + url.PathEscape(project) + "/" + path + "/" + url.PathEscape(name)
	if spec.operation == gcpEffectiveFirewallsOperation || spec.operation == gcpRegionalFirewallsOperation {
		base := "https://compute.googleapis.com/compute/v1/projects/" + url.PathEscape(project)
		network := base + "/global/networks/" + url.PathEscape(name)
		api := network + "/getEffectiveFirewalls"
		if spec.operation == gcpRegionalFirewallsOperation {
			api = base + "/regions/" + url.PathEscape(region) + "/firewallPolicies/getEffectiveFirewalls?" + url.Values{"network": {network}}.Encode()
		}
		if err := gcpJSONRequest(ctx, client, http.MethodGet, api, nil, spec.operation, &detail); err != nil {
			return provider.Page{Requests: 1}, err
		}
		row := newDeepDetailRow(a.Provider(), a.name, network, name, "compute", "compute.googleapis.com/Network", "network", "network", region, project)
		row["attributes"].(map[string]any)["effective_firewall"] = selectNetworkFields(detail, gcpEffectiveFirewallFields)
		return oneDeepDetailPage(row), nil
	}
	if err := gcpJSONRequest(ctx, client, http.MethodGet, endpoint, nil, spec.operation, &detail); err != nil {
		return provider.Page{}, err
	}
	if stringValue(detail["name"]) == "" {
		return provider.Page{}, deepNotFound(spec.operation, spec.kind)
	}
	return oneDeepDetailPage(networkDetailRow(a.Provider(), a.name, project, region, "compute.googleapis.com/"+lastName(typ), detail)), nil
}
