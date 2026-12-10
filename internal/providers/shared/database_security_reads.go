package shared

import (
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"strings"
)

const AwsRDSTLSOperation = "aws.rds.list_tls_parameters"

const AzurePostgreSQLTLSOperation = "azure.dbforpostgresql.get_tls_configuration"

const AzurePostgreSQLFirewallOperation = "azure.dbforpostgresql.list_firewall_rules"

func SetDatabasePublicSourceDecision(row map[string]any, network string, tlsRequired any) {
	SetPosture(row, "direct_public_network_decision", network)
	attrs := row["attributes"].(map[string]any)
	evidence, _ := attrs["evidence"].(map[string]any)
	if evidence == nil {
		evidence = map[string]any{}
		attrs["evidence"] = evidence
	}
	evidence["direct_public_plaintext_allowed_by_configuration"], evidence["database_login"] = "unavailable", "not_collected"
	switch {
	case network == "denied" || tlsRequired == true:
		SetPosture(row, "direct_public_plaintext_allowed_by_configuration", false)
	case network == "allowed" && tlsRequired == false:
		SetPosture(row, "direct_public_plaintext_allowed_by_configuration", true)
	default:
		return
	}
	evidence["direct_public_plaintext_allowed_by_configuration"] = "collected"
}

func AwsRDSTLSOperationSpec() provider.Operation {
	op := Operation(AwsRDSTLSOperation, model.ProviderAWS, "rds", "List configured TLS controls in one DB parameter group; follow the cursor even if a page has no TLS controls", DetailParameters("db_parameter_group_name"))
	op.RequestsPerRead = 2
	return op
}

func TlsParameter(value string) *bool {
	switch strings.ToLower(value) {
	case "on", "true", "1", "yes":
		b := true
		return &b
	case "off", "false", "0", "no":
		b := false
		return &b
	default:
		return nil
	}
}

func AzurePostgreSQLSecurityOperations() []provider.Operation {
	return []provider.Operation{
		Operation(AzurePostgreSQLTLSOperation, model.ProviderAzure, "dbforpostgresql", "Read require_secure_transport and pending restart status for an Azure PostgreSQL Flexible Server", DetailParameters("subscription_id", "resource_group", "name")),
		Operation(AzurePostgreSQLFirewallOperation, model.ProviderAzure, "dbforpostgresql", "List configured IPv4 firewall ranges for an Azure PostgreSQL Flexible Server", DetailParameters("subscription_id", "resource_group", "name")),
	}
}
