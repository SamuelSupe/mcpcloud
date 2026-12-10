package tencent

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func (a *tencentAdapter) readDatabaseSecurity(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	target, id, err := shared.RegionalDatabaseSecurityTarget(req, a.profile, a.name, shared.RegionalDatabaseSecurityOperation(a.Provider()))
	if err != nil {
		return provider.Page{}, err
	}
	client, err := shared.OpenVerifiedRegionalClient(ctx, a.openGroupRules, target)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	cred, err := a.credential()
	if err != nil {
		return provider.Page{Requests: 1}, shared.AttributeInstanceDetailError(err, target.Op)
	}
	cdb := newTencentCommonClient(cred, target.Region, "cdb.tencentcloudapi.com")
	params := map[string]any{"InstanceId": id}
	send := func(action string, out any) error {
		return client.(tencentGroupRuleClient).send(ctx, cdb, "cdb", "2017-03-20", action, params, out)
	}

	read := shared.DatabaseSecurityRead{Values: map[string]any{}}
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
		read.Fail(target, id, "security groups", err, "database_security_groups")
	} else {
		read.Values["database_security_groups"] = shared.DatabaseField(network.Groups)
	}
	var ssl struct{ Status string }
	if err := send("DescribeSSLStatus", &ssl); err != nil {
		read.Fail(target, id, "SSL", err, "transport_encryption_enabled")
	} else {
		read.Values["transport_encryption_enabled"] = shared.DatabaseField(shared.TlsParameter(ssl.Status))
	}
	var backup struct{ BackupExpireDays *int }
	if err := send("DescribeBackupConfig", &backup); err != nil {
		read.Fail(target, id, "backup policy", err, "backup_retention_days")
	} else {
		read.Values["backup_retention_days"] = shared.DatabaseField(backup.BackupExpireDays)
	}
	return read.Page(target, id, "cdb", "QCS::CDB::Instance", 4), nil
}
