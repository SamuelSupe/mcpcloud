package providers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"

	alirds "github.com/aliyun/alibaba-cloud-sdk-go/services/rds"
	tencent "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	tcprofile "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/profile"
	"github.com/volcengine/volcengine-go-sdk/service/rdsmysqlv2"
	volcrequest "github.com/volcengine/volcengine-go-sdk/volcengine/request"

	"mcpcloud/internal/config"
	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

var alibabaRDSEndpoints = alirds.GetEndpointMap()

func regionalDatabaseSecurityOperation(cloud model.Provider) provider.Operation {
	var op provider.Operation
	switch cloud {
	case model.ProviderAlibaba:
		op = operation(provider.AlibabaDatabaseSecurityOperation, cloud, "rds", "Read RDS IP allowlists, SSL or PostgreSQL HBA rule types, TDE and backup retention", detailParameters("instance_id"))
		op.RequestsPerRead = 6
		op = operationEvidence(op, "rds:DescribeDBInstanceAttribute rds:DescribeDBInstanceIPArrayList rds:DescribeDBInstanceSSL rds:DescribePGHbaConfig rds:DescribeDBInstanceTDE rds:DescribeBackupPolicy", "attributes.posture.allowed_ip_groups attributes.posture.transport_encryption_enabled attributes.posture.transport_encryption_required attributes.posture.postgresql_hba_rule_counts attributes.posture.transparent_data_encryption_enabled attributes.posture.backup_retention_days attributes.evidence")
	case model.ProviderTencent:
		op = operation(provider.TencentDatabaseSecurityOperation, cloud, "cdb", "Read MySQL database security groups, SSL availability and backup retention", detailParameters("instance_id"))
		op.RequestsPerRead = 4
	case model.ProviderVolcengine:
		op = operation(provider.VolcengineDatabaseSecurityOperation, cloud, "rdsmysql", "Read MySQL transparent data encryption and backup retention", detailParameters("instance_id"))
		op.RequestsPerRead = 3
	}
	return op
}

func regionalDatabaseSecurityTarget(req provider.NativeRequest, profile config.Profile, name string, op provider.Operation) (groupRuleTarget, string, error) {
	target := groupRuleTarget{cloud: op.Provider, profile: name, op: op.Name}
	if err := op.ValidateParams(req.Params); err != nil {
		return target, "", deepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return target, "", &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "database configuration returns one row"}
	}
	if req.RequestBudget > 0 && req.RequestBudget < op.RequestsPerRead {
		return target, "", &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "insufficient budget for database configuration reads"}
	}
	id, err := nativeLiteral(req.Params, "instance_id")
	if err != nil || !cloudRegionPattern.MatchString(id) {
		return target, "", &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "an exact database instance ID is required"}
	}
	target.region, err = exactDetailRegion(req.Region, profile.Regions, op.Name)
	if err != nil {
		return target, "", err
	}
	target.account, err = singleDetailAccount(profile, op.Name)
	return target, id, err
}

type databaseSecurityRead struct {
	values map[string]any
	errors map[string]string
	issue  *provider.Error
}

func (r *databaseSecurityRead) fail(target groupRuleTarget, id, source string, err error, fields ...string) {
	issue := &provider.Error{Code: "database_evidence_unavailable", Operation: target.op, ResourceID: id, Message: source + " evidence could not be collected"}
	if upstream, ok := err.(*provider.Error); ok {
		issue.Code, issue.Retryable = upstream.Code, upstream.Retryable
	}
	if r.issue == nil {
		r.issue = issue
	}
	if r.errors == nil {
		r.errors = map[string]string{}
	}
	for _, field := range fields {
		r.errors[field] = storageEvidenceState(issue)
	}
}

func (r *databaseSecurityRead) page(target groupRuleTarget, id, service, nativeType string, calls int) provider.Page {
	row := newDeepDetailRow(target.cloud, target.profile, id, id, service, nativeType, "database", "database", target.region, target.account)
	applyDatabasePosture(row, r.values)
	evidence := row["attributes"].(map[string]any)["evidence"].(map[string]any)
	for field, state := range r.errors {
		evidence[field] = state
	}
	return provider.Page{Rows: []map[string]any{row}, Scanned: 1, Requests: calls, Incomplete: r.issue}
}

func (a *alibabaAdapter) readDatabaseSecurity(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	target, id, err := regionalDatabaseSecurityTarget(req, a.profile, a.name, regionalDatabaseSecurityOperation(a.Provider()))
	if err != nil {
		return provider.Page{}, err
	}
	client, err := openVerifiedRegionalClient(ctx, a.openGroupRules, target)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	signed := client.(alibabaGroupRuleClient)
	engine, err := verifyAlibabaRDSEngine(ctx, signed, target, id)
	if err != nil {
		return provider.Page{Requests: 2}, err
	}
	calls := 5
	read := databaseSecurityRead{values: map[string]any{}}

	allow := alirds.CreateDescribeDBInstanceIPArrayListRequest()
	allow.Scheme, allow.DBInstanceId = "https", id
	setAlibabaTimeout(ctx, allow.RpcRequest)
	allowResult := alirds.CreateDescribeDBInstanceIPArrayListResponse()
	if err := signed.client.DoAction(allow, allowResult); err != nil {
		read.fail(target, id, "IP allowlist", signed.apiError(ctx, err), "allowed_ip_groups")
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
		read.values["allowed_ip_groups"] = groups
	} else {
		read.values["allowed_ip_groups"] = nil
	}

	switch engine {
	case "mysql", "sqlserver", "mariadb":
		calls++
		ssl := alirds.CreateDescribeDBInstanceSSLRequest()
		ssl.Scheme, ssl.DBInstanceId = "https", id
		setAlibabaTimeout(ctx, ssl.RpcRequest)
		tlsResult := alirds.CreateDescribeDBInstanceSSLResponse()
		if err := signed.client.DoAction(ssl, tlsResult); err != nil {
			read.fail(target, id, "SSL", signed.apiError(ctx, err), "transport_encryption_enabled", "transport_encryption_required")
		} else {
			read.values["transport_encryption_enabled"] = databaseField(tlsParameter(tlsResult.SSLEnabled))
			read.values["transport_encryption_required"] = databaseField(tlsParameter(tlsResult.ForceEncryption))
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
			read.fail(target, id, "running PostgreSQL HBA rules", signed.apiError(ctx, err), field)
		} else if result.DBInstanceId != id {
			read.fail(target, id, "running PostgreSQL HBA rules", target.invalidResponse("RDS returned HBA rules for a different database"), field)
		} else if result.RunningHbaItems.HbaItem == nil {
			read.values[field] = nil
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
			read.values[field] = counts
		}
	}

	tde := alirds.CreateDescribeDBInstanceTDERequest()
	tde.Scheme, tde.DBInstanceId = "https", id
	setAlibabaTimeout(ctx, tde.RpcRequest)
	tdeResult := alirds.CreateDescribeDBInstanceTDEResponse()
	if err := signed.client.DoAction(tde, tdeResult); err != nil {
		read.fail(target, id, "TDE", signed.apiError(ctx, err), "transparent_data_encryption_enabled")
	} else {
		read.values["transparent_data_encryption_enabled"] = databaseToggle(tdeResult.TDEStatus, "Enabled", "Disabled")
	}

	backup := alirds.CreateDescribeBackupPolicyRequest()
	backup.Scheme, backup.DBInstanceId = "https", id
	setAlibabaTimeout(ctx, backup.RpcRequest)
	backupResult := alirds.CreateDescribeBackupPolicyResponse()
	if err := signed.client.DoAction(backup, backupResult); err != nil {
		read.fail(target, id, "backup policy", signed.apiError(ctx, err), "backup_retention_days")
	} else {
		var data struct{ BackupRetentionPeriod *int }
		if json.Unmarshal(backupResult.GetHttpContentBytes(), &data) != nil {
			read.fail(target, id, "backup policy", invalidDatabaseResponse(target.op, "invalid retention response"), "backup_retention_days")
		} else {
			read.values["backup_retention_days"] = databaseField(data.BackupRetentionPeriod)
		}
	}
	return read.page(target, id, "rds", "ACS::RDS::DBInstance", calls), nil
}

func (a *tencentAdapter) readDatabaseSecurity(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	target, id, err := regionalDatabaseSecurityTarget(req, a.profile, a.name, regionalDatabaseSecurityOperation(a.Provider()))
	if err != nil {
		return provider.Page{}, err
	}
	client, err := openVerifiedRegionalClient(ctx, a.openGroupRules, target)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	cred, err := a.credential()
	if err != nil {
		return provider.Page{Requests: 1}, attributeInstanceDetailError(err, target.op)
	}
	p := tcprofile.NewClientProfile()
	p.HttpProfile.Endpoint = "cdb.tencentcloudapi.com"
	p.NetworkFailureMaxRetries, p.RateLimitExceededMaxRetries = 0, 0
	cdb := tencent.NewCommonClient(cred, target.region, p)
	params := map[string]any{"InstanceId": id}
	send := func(action string, out any) error {
		return client.(tencentGroupRuleClient).send(ctx, cdb, "cdb", "2017-03-20", action, params, out)
	}

	read := databaseSecurityRead{values: map[string]any{}}
	type group struct {
		SecurityGroupID string `json:"SecurityGroupId"`
		Inbound         []struct {
			CIDR      string `json:"CidrIp"`
			PortRange string `json:"PortRange"`
			Protocol  string `json:"IpProtocol"`
			Action    string `json:"Action"`
		} `json:"Inbound"`
	}
	var network struct{ Groups *[]group }
	if err := send("DescribeDBSecurityGroups", &network); err != nil {
		read.fail(target, id, "security groups", err, "database_security_groups")
	} else {
		read.values["database_security_groups"] = databaseField(network.Groups)
	}
	var ssl struct{ Status string }
	if err := send("DescribeSSLStatus", &ssl); err != nil {
		read.fail(target, id, "SSL", err, "transport_encryption_enabled")
	} else {
		read.values["transport_encryption_enabled"] = databaseField(tlsParameter(ssl.Status))
	}
	var backup struct{ BackupExpireDays *int }
	if err := send("DescribeBackupConfig", &backup); err != nil {
		read.fail(target, id, "backup policy", err, "backup_retention_days")
	} else {
		read.values["backup_retention_days"] = databaseField(backup.BackupExpireDays)
	}
	return read.page(target, id, "cdb", "QCS::CDB::Instance", 4), nil
}

func (a *volcengineAdapter) readDatabaseSecurity(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	target, id, err := regionalDatabaseSecurityTarget(req, a.profile, a.name, regionalDatabaseSecurityOperation(a.Provider()))
	if err != nil {
		return provider.Page{}, err
	}
	client, err := openVerifiedRegionalClient(ctx, a.openGroupRules, target)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	sess, err := a.session(target.region, target.op)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	sess.Config.HTTPClient = &http.Client{Transport: setupContextTransport{ctx, http.DefaultTransport}}
	rds := rdsmysqlv2.New(sess)
	apiError := client.(volcengineGroupRuleClient).apiError
	read := databaseSecurityRead{values: map[string]any{}}
	backup, err := rds.DescribeBackupPolicyWithContext(ctx, &rdsmysqlv2.DescribeBackupPolicyInput{InstanceId: &id})
	if err != nil {
		read.fail(target, id, "backup policy", apiError(ctx, err), "backup_retention_days")
	} else {
		read.values["backup_retention_days"] = databaseField(backup.DataBackupRetentionDay)
	}
	var tde struct{ TDEStatus string }
	request := rds.NewRequest(&volcrequest.Operation{Name: "DescribeDBInstanceTDE", HTTPMethod: http.MethodPost, HTTPPath: "/"}, &struct{ InstanceId string }{id}, &tde)
	request.HTTPRequest.Header.Set("Content-Type", "application/json; charset=utf-8")
	request.SetContext(ctx)
	if err := request.Send(); err != nil {
		read.fail(target, id, "TDE", apiError(ctx, err), "transparent_data_encryption_enabled")
	} else {
		read.values["transparent_data_encryption_enabled"] = databaseToggle(tde.TDEStatus, "Enable", "Disable")
	}
	return read.page(target, id, "rdsmysql", "Volcengine::RDSMySQL::Instance", 3), nil
}

func databaseToggle(value, enabled, disabled string) any {
	switch value {
	case enabled:
		return true
	case disabled:
		return false
	default:
		return nil
	}
}
