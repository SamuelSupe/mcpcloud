package shared

import (
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"strings"
	"time"
)

var AzureNetworkTypes = map[string]string{
	"azure.network.security_groups.get":     "networkSecurityGroups",
	"azure.network.load_balancers.get":      "loadBalancers",
	"azure.network.virtual_networks.get":    "virtualNetworks",
	"azure.network.nat_gateways.get":        "natGateways",
	"azure.network.network_interfaces.get":  "networkInterfaces",
	"azure.network.public_ip_addresses.get": "publicIPAddresses",
	"azure.network.route_tables.get":        "routeTables",
}

var GcpNetworkTypes = map[string]string{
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
	GcpEffectiveFirewallsOperation:            "global/networks",
	GcpRegionalFirewallsOperation:             "firewallPolicies",
}

const GcpEffectiveFirewallsOperation = "gcp.compute.networks.get_effective_firewalls"

const GcpRegionalFirewallsOperation = "gcp.compute.region_network_firewall_policies.get_effective_firewalls"

func init() {
	for op := range AzureNetworkTypes {
		DeepDetailCatalog[model.ProviderAzure] = append(DeepDetailCatalog[model.ProviderAzure], DeepDetailSpec{Operation: op, Service: "network", Domain: "network", Kind: "network", Description: "Read fixed Azure network resource topology without secrets", Parameters: DetailParameters("subscription_id", "resource_group", "name"), Required: []string{"subscription_id", "resource_group", "name"}})
	}
	for op, typ := range GcpNetworkTypes {
		keys := []string{"project_id", "name"}
		if !strings.HasPrefix(typ, "global/") {
			keys = append(keys, "location")
		}
		description := "Read fixed GCP network resource topology without secrets"
		if op == GcpEffectiveFirewallsOperation {
			description = "Read effective VPC firewall and attached policy evidence for one GCP network"
		}
		if op == GcpRegionalFirewallsOperation {
			description = "Read effective policies for one GCP VPC in one region"
		}
		DeepDetailCatalog[model.ProviderGCP] = append(DeepDetailCatalog[model.ProviderGCP], DeepDetailSpec{Operation: op, Service: "compute", Domain: "network", Kind: "network", Description: description, Parameters: DetailParameters(keys...), Required: keys})
	}
}

// Explicit field allowlist; do not forward descriptions, metadata, credentials,
// arbitrary properties or object bodies from cloud responses.
var TopologyFields = map[string]bool{}

func init() {
	for _, key := range strings.Fields("networkInterfaces ipConfigurations ipConfiguration privateIPAddressVersion publicIPAddressVersion publicIPAllocationMethod publicIPPrefix virtualMachine publicIPAddress routes nextHopType nextHopIpAddress disableBgpRoutePropagation destRange nextHopGateway nextHopInstance nextHopIp nextHopNetwork nextHopPeering nextHopVpnTunnel nextHopIlb routeType routeStatus address addressType users target") {
		TopologyFields[key] = true
	}
	for _, key := range strings.Fields("securityRules defaultSecurityRules priority direction access sourcePortRange destinationPortRange sourceAddressPrefix destinationAddressPrefix sourcePortRanges destinationPortRanges sourceAddressPrefixes destinationAddressPrefixes sourceApplicationSecurityGroups destinationApplicationSecurityGroups allowed denied sourceTags targetTags sourceServiceAccounts targetServiceAccounts disabled") {
		TopologyFields[key] = true
	}
	for _, key := range strings.Fields("id name location region selfLink kind properties provisioningState frontendIPConfigurations backendAddressPools loadBalancingRules probes inboundNatRules backendIPConfigurations loadBalancerBackendAddresses frontendIPConfiguration backendAddressPool probe publicIPAddress privateIPAddress privateIPAllocationMethod subnet networkSecurityGroup routeTable natGateway addressSpace addressPrefixes addressPrefix subnets publicIpAddresses publicIpPrefixes idleTimeoutInMinutes protocol frontendPort backendPort port enableFloatingIP loadDistribution requestPath intervalInSeconds numberOfProbes ipAddress virtualNetwork backendAddressPools network subnetwork sourceIpRanges destinationIpRanges sourceRanges destinationRanges IPAddress IPProtocol ports portRange backendService healthChecks backends group balancingMode capacityScaler maxUtilization sessionAffinity loadBalancingScheme timeoutSec namedPorts nats natIpAllocateOption natIps sourceSubnetworkIpRangesToNat subnetworks sourceIpRangesToNat secondaryIpRangeNames enableDynamicPortAllocation minPortsPerVm maxPortsPerVm enableEndpointIndependentMapping logConfig enable filter routerInterfaces interfaces ipCidrRange secondaryIpRanges rangeName enableFlowLogs privateIpGoogleAccess routingConfig routingMode autoCreateSubnetworks mtu BGP bgp asn advertisedIpRanges range advertisedGroups advertiseMode") {
		TopologyFields[key] = true
	}
}

func SafeTopology(value any) any {
	return SelectNetworkFields(value, TopologyFields)
}

func SelectNetworkFields(value any, fields map[string]bool) any {
	switch v := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for key, item := range v {
			if fields[key] {
				out[key] = SelectNetworkFields(item, fields)
			}
		}
		return out
	case []any:
		out := make([]any, 0, len(v))
		for _, item := range v {
			out = append(out, SelectNetworkFields(item, fields))
		}
		return out
	case string, bool, float64, nil:
		return v
	default:
		return nil
	}
}

var GcpEffectiveFirewallFields = func() map[string]bool {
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

func NetworkDetailRow(cloud model.Provider, profile, scope, region, typ string, detail map[string]any) map[string]any {
	id := StringValue(detail["id"])
	if cloud == model.ProviderGCP {
		id = StringValue(detail["selfLink"])
	}
	row := BaseRow(cloud, profile, id, StringValue(detail["name"]), "network", typ, region, scope, time.Now())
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
	row["attributes"].(map[string]any)["topology"] = SafeTopology(detail)
	return row
}
