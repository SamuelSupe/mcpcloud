package alibaba

import (
	"context"
	"encoding/json"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	alirds "github.com/aliyun/alibaba-cloud-sdk-go/services/rds"
	"net/netip"
	"strings"
)

var alibabaRDSEndpoints = alirds.GetEndpointMap()

func (a *alibabaAdapter) readDatabaseSecurity(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	target, id, err := shared.RegionalDatabaseSecurityTarget(req, a.profile, a.name, shared.RegionalDatabaseSecurityOperation(a.Provider()))
	if err != nil {
		return provider.Page{}, err
	}
	client, err := shared.OpenVerifiedRegionalClient(ctx, a.openGroupRules, target)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	signed := client.(alibabaGroupRuleClient)
	engine, err := verifyAlibabaRDSEngine(ctx, signed, target, id)
	if err != nil {
		return provider.Page{Requests: 2}, err
	}
	calls := 5
	read := shared.DatabaseSecurityRead{Values: map[string]any{}}

	allow := alirds.CreateDescribeDBInstanceIPArrayListRequest()
	allow.Scheme, allow.DBInstanceId = "https", id
	setAlibabaTimeout(ctx, allow.RpcRequest)
	allowResult := alirds.CreateDescribeDBInstanceIPArrayListResponse()
	if err := signed.client.DoAction(allow, allowResult); err != nil {
		read.Fail(target, id, "IP allowlist", signed.apiError(ctx, err), "allowed_ip_groups")
	} else if items := allowResult.Items.DBInstanceIPArray; items != nil {
		groups := make([]map[string]any, 0, len(items))
		for _, group := range items {
			addresses := []string{}
			opaque := false
			for _, raw := range strings.Split(group.SecurityIPList, ",") {
				value := strings.TrimSpace(raw)
				if value == "" {
					continue
				}
				if address, err := netip.ParseAddr(value); err == nil && address.Zone() == "" {
					addresses = append(addresses, address.String())
				} else if cidr, err := netip.ParsePrefix(value); err == nil {
					addresses = append(addresses, cidr.Masked().String())
				} else {
					opaque = true
				}
			}
			groups = append(groups, map[string]any{"name": group.DBInstanceIPArrayName, "network_type": group.WhitelistNetworkType, "source_addresses": addresses, "has_unparsed_entries": opaque})
		}
		read.Values["allowed_ip_groups"] = groups
	} else {
		read.Values["allowed_ip_groups"] = nil
	}

	switch engine {
	case "mysql", "sqlserver", "mariadb":
		calls++
		ssl := alirds.CreateDescribeDBInstanceSSLRequest()
		ssl.Scheme, ssl.DBInstanceId = "https", id
		setAlibabaTimeout(ctx, ssl.RpcRequest)
		tlsResult := alirds.CreateDescribeDBInstanceSSLResponse()
		if err := signed.client.DoAction(ssl, tlsResult); err != nil {
			read.Fail(target, id, "SSL", signed.apiError(ctx, err), "transport_encryption_enabled", "transport_encryption_required")
		} else {
			read.Values["transport_encryption_enabled"] = shared.DatabaseField(shared.TlsParameter(tlsResult.SSLEnabled))
			read.Values["transport_encryption_required"] = shared.DatabaseField(shared.TlsParameter(tlsResult.ForceEncryption))
		}
	case "postgresql":
		// The PostgreSQL SSL status API can include the server private key.
		calls++
		hba := alirds.CreateDescribePGHbaConfigRequest()
		hba.Scheme, hba.DBInstanceId = "https", id
		setAlibabaTimeout(ctx, hba.RpcRequest)
		result := alirds.CreateDescribePGHbaConfigResponse()
		const field = "postgresql_hba_rule_counts"
		if err := signed.client.DoAction(hba, result); err != nil {
			read.Fail(target, id, "running PostgreSQL HBA rules", signed.apiError(ctx, err), field)
		} else if result.DBInstanceId != id {
			read.Fail(target, id, "running PostgreSQL HBA rules", target.InvalidResponse("RDS returned HBA rules for a different database"), field)
		} else if result.RunningHbaItems.HbaItem == nil {
			read.Values[field] = nil
		} else {
			counts := map[string]int{"host": 0, "hostssl": 0, "hostnossl": 0, "other": 0}
			for _, rule := range result.RunningHbaItems.HbaItem {
				switch rule.Type {
				case "host", "hostssl", "hostnossl":
					counts[rule.Type]++
				default:
					counts["other"]++
				}
			}
			read.Values[field] = counts
		}
	}

	tde := alirds.CreateDescribeDBInstanceTDERequest()
	tde.Scheme, tde.DBInstanceId = "https", id
	setAlibabaTimeout(ctx, tde.RpcRequest)
	tdeResult := alirds.CreateDescribeDBInstanceTDEResponse()
	if err := signed.client.DoAction(tde, tdeResult); err != nil {
		read.Fail(target, id, "TDE", signed.apiError(ctx, err), "transparent_data_encryption_enabled")
	} else {
		read.Values["transparent_data_encryption_enabled"] = shared.DatabaseToggle(tdeResult.TDEStatus, "Enabled", "Disabled")
	}

	backup := alirds.CreateDescribeBackupPolicyRequest()
	backup.Scheme, backup.DBInstanceId = "https", id
	setAlibabaTimeout(ctx, backup.RpcRequest)
	backupResult := alirds.CreateDescribeBackupPolicyResponse()
	if err := signed.client.DoAction(backup, backupResult); err != nil {
		read.Fail(target, id, "backup policy", signed.apiError(ctx, err), "backup_retention_days")
	} else {
		var data struct{ BackupRetentionPeriod *int }
		if json.Unmarshal(backupResult.GetHttpContentBytes(), &data) != nil {
			read.Fail(target, id, "backup policy", shared.InvalidDatabaseResponse(target.Op, "invalid retention response"), "backup_retention_days")
		} else {
			read.Values["backup_retention_days"] = shared.DatabaseField(data.BackupRetentionPeriod)
		}
	}
	return read.Page(target, id, "rds", "ACS::RDS::DBInstance", calls), nil
}
