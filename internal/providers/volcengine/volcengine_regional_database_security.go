package volcengine

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"github.com/volcengine/volcengine-go-sdk/service/rdsmysqlv2"
	volcrequest "github.com/volcengine/volcengine-go-sdk/volcengine/request"
	"net/http"
)

func (a *volcengineAdapter) readDatabaseSecurity(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	target, id, err := shared.RegionalDatabaseSecurityTarget(req, a.profile, a.name, shared.RegionalDatabaseSecurityOperation(a.Provider()))
	if err != nil {
		return provider.Page{}, err
	}
	client, err := shared.OpenVerifiedRegionalClient(ctx, a.openGroupRules, target)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	sess, err := a.session(target.Region, target.Op)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	rds := rdsmysqlv2.New(sess)
	apiError := client.(volcengineGroupRuleClient).apiError
	read := shared.DatabaseSecurityRead{Values: map[string]any{}}
	backup, err := rds.DescribeBackupPolicyWithContext(ctx, &rdsmysqlv2.DescribeBackupPolicyInput{InstanceId: &id})
	if err != nil {
		read.Fail(target, id, "backup policy", apiError(ctx, err), "backup_retention_days")
	} else {
		read.Values["backup_retention_days"] = shared.DatabaseField(backup.DataBackupRetentionDay)
	}
	var tde struct{ TDEStatus string }
	request := rds.NewRequest(&volcrequest.Operation{Name: "DescribeDBInstanceTDE", HTTPMethod: http.MethodPost, HTTPPath: "/"}, &struct{ InstanceId string }{id}, &tde)
	request.HTTPRequest.Header.Set("Content-Type", "application/json; charset=utf-8")
	request.SetContext(ctx)
	if err := request.Send(); err != nil {
		read.Fail(target, id, "TDE", apiError(ctx, err), "transparent_data_encryption_enabled")
	} else {
		read.Values["transparent_data_encryption_enabled"] = shared.DatabaseToggle(tde.TDEStatus, "Enable", "Disable")
	}
	return read.Page(target, id, "rdsmysql", "Volcengine::RDSMySQL::Instance", 3), nil
}
