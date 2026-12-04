package providers

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"mcpcloud/internal/config"
	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

func TestRegionalDatabaseConfigurationUsesFixedReads(t *testing.T) {
	t.Setenv("ALIBABA_CLOUD_ACCESS_KEY_ID", "fixture")
	t.Setenv("ALIBABA_CLOUD_ACCESS_KEY_SECRET", "fixture")
	t.Setenv("TENCENTCLOUD_SECRET_ID", "fixture")
	t.Setenv("TENCENTCLOUD_SECRET_KEY", "fixture")
	t.Setenv("VOLCENGINE_ACCESS_KEY_ID", "fixture")
	t.Setenv("VOLCENGINE_SECRET_ACCESS_KEY", "fixture")
	t.Setenv("HUAWEICLOUD_SDK_AK", "fixture")
	t.Setenv("HUAWEICLOUD_SDK_SK", "fixture")
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	const account = "123456789"
	const project = "12345678901234567890123456789012"
	omitHBAPriority := false
	hbaStatus, tlsHistory := "success", "normal"
	const hbaRules = `[{"priority":3,"type":"host","database":"main","user":"operator","address":"192.0.2.0/24","method":"scram-sha-256"},{%s"type":"hostnossl","database":"main","user":"operator","address":"192.0.2.0","mask":"255.255.255.0","method":"reject","unused":"private-hba-detail"}]`
	http.DefaultTransport = providerTestRoundTripper(func(req *http.Request) (*http.Response, error) {
		action := req.URL.Query().Get("Action")
		host := req.URL.Hostname()
		if host == "rds.cn-north-4.myhuaweicloud.com" && req.Method == http.MethodGet {
			switch req.URL.Path {
			case "/v3/" + project + "/instances":
				if req.URL.Query().Get("id") != "pg-demo" || req.URL.Query().Get("limit") != "1" {
					return nil, fmt.Errorf("Huawei HBA verification was not limited to the requested instance")
				}
				return providerTestHTTPResponse(req, `{"instances":[{"id":"pg-demo","datastore":{"type":"PostgreSQL"}}]}`), nil
			case "/v3/" + project + "/instances/pg-demo/hba-info":
				priority := `"priority":0,`
				if omitHBAPriority {
					priority = ""
				}
				return providerTestHTTPResponse(req, fmt.Sprintf(hbaRules, priority)), nil
			case "/v3/" + project + "/instances/pg-demo/hba-info/history":
				snapshot := fmt.Sprintf(hbaRules, `"priority":0,`)
				if hbaStatus == "mismatch" {
					snapshot = strings.Replace(snapshot, "reject", "md5", 1)
				}
				if hbaStatus == "empty" {
					return providerTestHTTPResponse(req, `[]`), nil
				}
				status := hbaStatus
				if status == "mismatch" {
					status = "success"
				}
				return providerTestHTTPResponse(req, fmt.Sprintf(`[{"time":"2026-12-03 01:00:00","status":%q,"after_confs":%s},{"time":"2026-12-03 00:00:00","status":"failed","fail_reason":"private-hba-detail"}]`, status, snapshot)), nil
			case "/v3/" + project + "/instances/pg-demo/configuration-histories", "/v3/" + project + "/instances/mysql-demo/configuration-histories":
				param := req.URL.Query().Get("param_name")
				if (param != "ssl" && param != "require_secure_transport") || req.URL.Query().Get("end_time") == "" {
					return nil, fmt.Errorf("unscoped TLS history: %v", req.URL)
				}
				if tlsHistory == "denied" {
					resp := providerTestHTTPResponse(req, `{"error_code":"RDS.0030","error_msg":"denied"}`)
					resp.StatusCode = http.StatusForbidden
					return resp, nil
				}
				if tlsHistory == "empty" {
					return providerTestHTTPResponse(req, `{"total_count":0,"histories":[]}`), nil
				}
				// The first page is newer. The older page must not override it.
				when, value := "2026-12-03T00:00:00+0000", "on"
				if req.URL.Query().Get("offset") == "1" {
					when, value = "2026-12-01T22:00:00+0000", "off"
					if tlsHistory == "repeat" {
						when = "2026-12-03T00:00:00+0000"
					}
				} else if tlsHistory == "mismatch" {
					value = "off"
				}
				return providerTestHTTPResponse(req, fmt.Sprintf(`{"total_count":2,"histories":[{"parameter_name":%q,"new_value":%q,"update_result":"SUCCESS","applied":%t,"update_time":%q,"apply_time":"2026-12-03T01:00:00+0000"}]}`, param, value, param == "ssl", when)), nil
			case "/v3/" + project + "/instances/mysql-demo/configurations":
				return providerTestHTTPResponse(req, `{"datastore_name":"mysql","configuration_parameters":[{"name":"require_secure_transport","value":"ON","restart_required":true}]}`), nil
			case "/v3/" + project + "/instances/pg-demo/configurations":
				return providerTestHTTPResponse(req, `{"datastore_name":"postgresql","configuration_parameters":[{"name":"ssl","value":"on"}]}`), nil
			}
		}
		if strings.HasSuffix(host, ".aliyuncs.com") {
			if err := req.ParseForm(); err != nil {
				return nil, err
			}
			if host == "sts.cn-hangzhou.aliyuncs.com" && req.Form.Get("Action") == "GetCallerIdentity" {
				return providerTestHTTPResponse(req, `{"AccountId":"123456789"}`), nil
			}
			if host != "rds.aliyuncs.com" || req.Form.Get("DBInstanceId") != "pgm-demo" {
				return nil, fmt.Errorf("unexpected Alibaba RDS request to %s", host)
			}
			switch req.Form.Get("Action") {
			case "DescribeDBInstanceAttribute":
				return providerTestHTTPResponse(req, `{"Items":{"DBInstanceAttribute":[{"DBInstanceId":"pgm-demo","RegionId":"cn-hangzhou","Engine":"PostgreSQL"}]}}`), nil
			case "DescribeDBInstanceIPArrayList":
				return providerTestHTTPResponse(req, `{"Items":{"DBInstanceIPArray":[{"DBInstanceIPArrayName":"default","SecurityIPList":"192.0.2.1,2001:db8::9/64"}]}}`), nil
			case "DescribePGHbaConfig":
				return providerTestHTTPResponse(req, `{"DBInstanceId":"pgm-demo","DefaultHbaItems":{"HbaItem":[{"Type":"host"}]},"RunningHbaItems":{"HbaItem":[{"PriorityId":7,"Type":"hostssl","User":"all","Database":"main","Address":"192.0.2.0/24","Method":"scram-sha-256","Option":"sensitive-option"},{"PriorityId":3,"Type":"hostnossl","User":"all","Database":"main","Address":"192.0.2.0/24","Method":"reject"},{"PriorityId":1,"Type":"local"}]}}`), nil
			case "DescribeDBInstanceTDE":
				return providerTestHTTPResponse(req, `{"TDEStatus":"Enabled"}`), nil
			case "DescribeBackupPolicy":
				return providerTestHTTPResponse(req, `{"BackupRetentionPeriod":7}`), nil
			}
		}
		if strings.HasSuffix(host, ".tencentcloudapi.com") {
			switch req.Header.Get("X-TC-Action") {
			case "GetCallerIdentity":
				return providerTestHTTPResponse(req, `{"Response":{"AccountId":"123456789"}}`), nil
			case "DescribeDBSecurityGroups":
				return providerTestHTTPResponse(req, `{"Response":{"Groups":[]}}`), nil
			case "DescribeSSLStatus":
				return providerTestHTTPResponse(req, `{"Response":{"Error":{"Code":"UnauthorizedOperation","Message":"sensitive detail"}}}`), nil
			case "DescribeBackupConfig":
				return providerTestHTTPResponse(req, `{"Response":{"BackupExpireDays":0}}`), nil
			}
		}
		if strings.HasSuffix(host, ".volcengineapi.com") {
			switch action {
			case "GetCallerIdentity":
				return providerTestHTTPResponse(req, `{"Result":{"AccountId":123456789}}`), nil
			case "DescribeBackupPolicy":
				return providerTestHTTPResponse(req, `{"Result":{"DataBackupRetentionDay":8}}`), nil
			case "DescribeDBInstanceTDE":
				if req.Method != http.MethodPost || req.URL.Query().Get("Version") != "2022-01-01" {
					return nil, fmt.Errorf("unexpected Volcengine TDE contract")
				}
				return providerTestHTTPResponse(req, `{"Result":{"TDEStatus":"Disable"}}`), nil
			}
		}
		return nil, fmt.Errorf("unexpected provider request to %s (%s)", host, action)
	})
	base := config.Profile{Credential: config.Credential{Source: "env"}, Scopes: config.Scopes{Accounts: []string{account}}}
	for _, test := range []struct {
		cloud       model.Provider
		adapter     provider.Adapter
		region, id  string
		calls, days int
	}{
		{model.ProviderAlibaba, &alibabaAdapter{name: "test", profile: base}, "cn-hangzhou", "pgm-demo", 6, 7},
		{model.ProviderTencent, &tencentAdapter{name: "test", profile: base}, "ap-singapore", "cdb-demo", 4, 0},
		{model.ProviderVolcengine, &volcengineAdapter{name: "test", profile: base}, "cn-beijing", "mysql-demo", 3, 8},
	} {
		t.Run(string(test.cloud), func(t *testing.T) {
			op := regionalDatabaseSecurityOperation(test.cloud)
			page, err := test.adapter.NativeRead(context.Background(), provider.NativeRequest{Operation: op.Name, Region: test.region, Params: map[string]any{"instance_id": test.id}})
			if err != nil || len(page.Rows) != 1 {
				t.Fatalf("unexpected native result: %+v, %v", page, err)
			}
			attrs := page.Rows[0]["attributes"].(map[string]any)
			posture := attrs["posture"].(map[string]any)
			evidence := attrs["evidence"].(map[string]any)
			if page.Requests != test.calls || fmt.Sprint(posture["backup_retention_days"]) != fmt.Sprint(test.days) || evidence["backup_retention_days"] != "collected" {
				t.Fatalf("incorrect backup settings: %+v", page)
			}
			switch test.cloud {
			case model.ProviderAlibaba:
				counts, _ := posture["postgresql_hba_rule_counts"].(map[string]int)
				if page.Incomplete != nil || posture["transport_encryption_enabled"] != nil || evidence["transport_encryption_enabled"] != "not_collected" || posture["transport_encryption_required"] != nil || posture["transparent_data_encryption_enabled"] != true ||
					counts["hostssl"] != 1 || counts["hostnossl"] != 1 || counts["other"] != 1 || counts["host"] != 0 || strings.Contains(fmt.Sprint(page.Rows), "sensitive-option") {
					t.Fatalf("incorrect Alibaba evidence: %+v", page)
				}
			case model.ProviderTencent:
				if page.Incomplete == nil || page.Incomplete.Code != "permission_denied" || evidence["transport_encryption_enabled"] != "permission_denied" {
					t.Fatalf("incorrect Tencent evidence: %+v", page)
				}
			case model.ProviderVolcengine:
				if page.Incomplete != nil || posture["transparent_data_encryption_enabled"] != false {
					t.Fatalf("incorrect Volcengine TDE evidence: %+v", page)
				}
			}
		})
	}
	a := &alibabaAdapter{name: "test", profile: base}
	request := provider.NativeRequest{Operation: alibabaPostgresHBAOperation, Region: "cn-hangzhou", Params: map[string]any{"instance_id": "pgm-demo", "client_ip": "192.0.2.5", "database": "main", "database_user": "reader"}}
	page, err := a.NativeRead(context.Background(), request)
	if err != nil || page.Incomplete != nil || len(page.Rows) != 1 || page.Requests != 3 {
		t.Fatalf("unexpected HBA evaluation: %+v %v", page, err)
	}
	posture := page.Rows[0]["attributes"].(map[string]any)["posture"].(map[string]any)
	if posture["tls_hba_decision"] != "authentication_required" || posture["plaintext_hba_decision"] != "rejected" || posture["hba_tls_required"] != true ||
		strings.Contains(fmt.Sprint(page.Rows), "sensitive-option") {
		t.Fatalf("incorrect HBA evaluation for the selected source: %+v", page.Rows)
	}
	request.Params["client_ip"] = "198.51.100.1"
	page, err = a.NativeRead(context.Background(), request)
	if err != nil || len(page.Rows) != 1 || page.Rows[0]["attributes"].(map[string]any)["posture"].(map[string]any)["hba_tls_required"] != nil {
		t.Fatalf("an unmatched source was treated as a TLS requirement: %+v %v", page, err)
	}
	huawei := &huaweiAdapter{name: "huawei-prod", profile: config.Profile{Credential: base.Credential, Scopes: config.Scopes{Projects: []string{project}}}}
	for _, test := range []struct {
		id, observed string
		restart      any
	}{
		{"mysql-demo", "transport_encryption_configured_required", true},
		{"pg-demo", "transport_encryption_configured_enabled", nil},
	} {
		page, err := huawei.NativeRead(context.Background(), provider.NativeRequest{Operation: huaweiRDSTLSOperation, Region: "cn-north-4", Params: map[string]any{"project_id": project, "instance_id": test.id}})
		if err != nil || len(page.Rows) != 1 || page.Requests != 3 || page.Incomplete != nil {
			t.Fatalf("unexpected Huawei TLS evidence: %+v %v", page, err)
		}
		posture := page.Rows[0]["attributes"].(map[string]any)["posture"].(map[string]any)
		if posture[test.observed] != true || posture["tls_parameter_change_requires_restart"] != test.restart || posture["transport_encryption_required"] != nil {
			t.Fatalf("Huawei configured parameter conflated with applied enforcement: %+v", posture)
		}
		wantStatus := "pending"
		if test.id == "pg-demo" {
			wantStatus = "applied"
			if posture["tls_parameter_applied_at"] != "2026-12-03T01:00:00Z" {
				t.Fatalf("missing confirmed application timestamp: %v", posture)
			}
		}
		if posture["tls_parameter_apply_status"] != wantStatus {
			t.Fatalf("wrong TLS apply status: %+v", posture)
		}
	}
	for _, tc := range []struct {
		mode   string
		budget int
		code   string
	}{
		{"empty", 4, ""}, {"mismatch", 4, ""}, {"denied", 4, "permission_denied"}, {"repeat", 4, "invalid_provider_response"}, {"normal", 2, "query_budget_exceeded"},
	} {
		tlsHistory = tc.mode
		page, err := huawei.NativeRead(context.Background(), provider.NativeRequest{Operation: huaweiRDSTLSOperation, Region: "cn-north-4", RequestBudget: tc.budget, Params: map[string]any{"project_id": project, "instance_id": "pg-demo"}})
		if err != nil || len(page.Rows) != 1 || page.Requests > tc.budget {
			t.Fatalf("TLS %s: %+v %v", tc.mode, page, err)
		}
		posture := page.Rows[0]["attributes"].(map[string]any)["posture"].(map[string]any)
		if posture["transport_encryption_configured_enabled"] != true || posture["tls_parameter_apply_status"] != nil || (tc.code == "" && page.Incomplete != nil) || (tc.code != "" && (page.Incomplete == nil || page.Incomplete.Code != tc.code)) {
			t.Fatalf("TLS %s: %+v", tc.mode, page)
		}
	}
	req := provider.NativeRequest{Operation: huaweiPostgresHBAOperation, Region: "cn-north-4", Params: map[string]any{
		"project_id": project, "instance_id": "pg-demo", "client_ip": "192.0.2.5", "database": "main", "database_user": "operator",
	}}
	for _, tc := range []struct {
		omitPriority bool
		tls, clear   string
		hbaRequired  any
		history      string
		apply        any
	}{
		{false, "authentication_required", "rejected", true, "success", "applied"},
		{false, "authentication_required", "rejected", true, "setting", "pending"},
		{false, "authentication_required", "rejected", true, "failed", "failed"},
		{false, "authentication_required", "rejected", true, "mismatch", nil},
		{false, "authentication_required", "rejected", true, "empty", nil},
		{true, "unknown", "unknown", nil, "success", nil},
	} {
		omitHBAPriority, hbaStatus = tc.omitPriority, tc.history
		page, err := huawei.NativeRead(context.Background(), req)
		if err != nil || page.Incomplete != nil || len(page.Rows) != 1 || page.Requests != 3 {
			t.Fatalf("unexpected Huawei HBA result: %+v %v", page, err)
		}
		attrs := page.Rows[0]["attributes"].(map[string]any)
		posture := attrs["posture"].(map[string]any)
		state := attrs["evidence"].(map[string]any)
		if posture["tls_hba_decision"] != tc.tls || posture["plaintext_hba_decision"] != tc.clear || posture["hba_tls_required"] != tc.hbaRequired ||
			posture["hba_configuration_apply_status"] != tc.apply || state["hba_runtime"] != "not_collected" || strings.Contains(fmt.Sprint(page.Rows), "private-hba-detail") {
			t.Fatalf("unexpected Huawei HBA decisions: %+v", attrs)
		}
	}
}
