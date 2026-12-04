package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"mcpcloud/internal/config"
	"mcpcloud/internal/provider"
)

func TestRegionalDiskEvidenceUsesScopedReads(t *testing.T) {
	for _, name := range []string{"ALIBABA_CLOUD_ACCESS_KEY_ID", "ALIBABA_CLOUD_ACCESS_KEY_SECRET", "HUAWEICLOUD_SDK_AK", "HUAWEICLOUD_SDK_SK", "TENCENTCLOUD_SECRET_ID", "TENCENTCLOUD_SECRET_KEY", "VOLCENGINE_ACCESS_KEY_ID", "VOLCENGINE_SECRET_ACCESS_KEY"} {
		t.Setenv(name, "fixture")
	}
	const account = "123456789"
	const project = "12345678901234567890123456789012"
	const key = "12345678-1234-1234-1234-123456789012"
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	var ebsMode string
	http.DefaultTransport = providerTestRoundTripper(func(req *http.Request) (*http.Response, error) {
		host := req.URL.Hostname()
		switch {
		case strings.HasSuffix(host, ".aliyuncs.com"):
			if err := req.ParseForm(); err != nil {
				return nil, err
			}
			switch req.Form.Get("Action") {
			case "GetCallerIdentity":
				return providerTestHTTPResponse(req, `{"AccountId":"123456789"}`), nil
			case "DescribeDisks":
				switch req.Form.Get("DiskIds") {
				case `["d-test"]`:
					return providerTestHTTPResponse(req, `{"Disks":{"Disk":[{"DiskId":"d-test","RegionId":"cn-hangzhou","Encrypted":false,"InstanceId":"i-owner"}]}}`), nil
				case `["d-missing"]`:
					return providerTestHTTPResponse(req, `{"Disks":{"Disk":[{"DiskId":"d-missing","RegionId":"cn-hangzhou"}]}}`), nil
				case `["d-encrypted"]`:
					return providerTestHTTPResponse(req, `{"Disks":{"Disk":[{"DiskId":"d-encrypted","RegionId":"cn-hangzhou","Encrypted":true,"KMSKeyId":"`+key+`"}]}}`), nil
				}
			case "DescribeKey":
				if host == "kms.cn-hangzhou.aliyuncs.com" && req.Form.Get("KeyId") == key {
					return providerTestHTTPResponse(req, `{"KeyMetadata":{"KeyId":"`+key+`","Arn":"acs:kms:cn-hangzhou:`+account+`:key/`+key+`"}}`), nil
				}
			case "ListAliasesByKeyId":
				if host == "kms.cn-hangzhou.aliyuncs.com" && req.Form.Get("KeyId") == key {
					return providerTestHTTPResponse(req, `{"TotalCount":1,"PageNumber":1,"Aliases":{"Alias":[{"KeyId":"`+key+`","AliasName":"alias/acs/ecs","AliasArn":"acs:kms:cn-hangzhou:`+account+`:alias/acs/ecs"}]}}`), nil
				}
			}
		case strings.HasSuffix(host, ".myhuaweicloud.com"):
			if req.URL.Path == "/v2/"+project+"/cloudsnapshots/snap-test" {
				return providerTestHTTPResponse(req, `{"snapshot":{"id":"snap-test","volume_id":"disk-source","metadata":{"__system__encrypted":"1","__system__cmkid":"hidden-key"},"os-extended-snapshot-attributes:project_id":"12345678901234567890123456789012"}}`), nil
			}
			if req.URL.Path == "/v2/"+project+"/cloudsnapshots/snap-standard" {
				out := providerTestHTTPResponse(req, `{"error":{"code":"EVS.0010","message":"not found"}}`)
				out.StatusCode = http.StatusNotFound
				return out, nil
			}
			if req.URL.Path == "/v5/"+project+"/snapshots/snap-standard" && req.Method == http.MethodGet {
				return providerTestHTTPResponse(req, `{"snapshot":{"id":"snap-standard","project_id":"12345678901234567890123456789012","category":"standard","volume_id":"disk-source","encrypted":true,"cmk_id":"`+key+`","encrypt_algorithm":"AES-256"}}`), nil
			}
			if req.URL.Path == "/v1.0/"+project+"/kms/describe-key" && req.Method == http.MethodPost {
				var input struct {
					Key string `json:"key_id"`
				}
				if json.NewDecoder(req.Body).Decode(&input) == nil && input.Key == key {
					return providerTestHTTPResponse(req, `{"key_info":{"key_id":"`+key+`","default_key_flag":"0"}}`), nil
				}
			}
		case strings.HasSuffix(host, ".tencentcloudapi.com"):
			switch req.Header.Get("X-TC-Action") {
			case "GetCallerIdentity":
				return providerTestHTTPResponse(req, `{"Response":{"AccountId":"123456789"}}`), nil
			case "DescribeDisks":
				return providerTestHTTPResponse(req, `{"Response":{"DiskSet":[{"DiskId":"disk-test","InstanceId":"ins-owner","Encrypt":true,"EncryptType":"ENCRYPT_V2","KmsKeyId":"`+key+`"}]}}`), nil
			case "DescribeKey":
				var input struct{ KeyId string }
				if host == "kms.tencentcloudapi.com" && json.NewDecoder(req.Body).Decode(&input) == nil && input.KeyId == key {
					return providerTestHTTPResponse(req, `{"Response":{"KeyMetadata":{"KeyId":"`+key+`","Owner":"CBS"}}}`), nil
				}
			case "DescribeSnapshots":
				return providerTestHTTPResponse(req, `{"Response":{"SnapshotSet":[{"SnapshotId":"snap-foreign"}]}}`), nil
			}
		case strings.HasSuffix(host, ".volcengineapi.com"):
			switch req.URL.Query().Get("Action") {
			case "GetCallerIdentity":
				return providerTestHTTPResponse(req, `{"Result":{"AccountId":123456789}}`), nil
			case "DescribeSnapshots":
				if ebsMode == "direct" {
					return providerTestHTTPResponse(req, `{"Result":{"Snapshots":[{"SnapshotId":"snap-test","VolumeId":"vol-source","Encrypted":false}]}}`), nil
				}
				return providerTestHTTPResponse(req, `{"Result":{"Snapshots":[{"SnapshotId":"snap-test","VolumeId":"vol-source"}]}}`), nil
			case "DescribeVolumes":
				if ebsMode != "" {
					return providerTestHTTPResponse(req, `{"Result":{"Volumes":[{"VolumeId":"vol-encrypted","Encrypted":true,"KMSKeyId":"`+key+`"}]}}`), nil
				}
				return providerTestHTTPResponse(req, `{"Result":{"Volumes":[{"VolumeId":"vol-encrypted","InstanceId":"i-owned"}]}}`), nil
			case "GetResource":
				var input struct{ Identifier, TypeName string }
				if err := json.NewDecoder(req.Body).Decode(&input); err != nil {
					return nil, err
				}
				var properties string
				switch input.Identifier + "/" + input.TypeName {
				case "snap-test/Volcengine::StorageEBS::Snapshot":
					properties = `{"SnapshotId":"snap-test","VolumeId":"vol-source"}`
				case "vol-encrypted/Volcengine::StorageEBS::Volume":
					properties = `{"VolumeId":"vol-encrypted","Encrypted":true,"KmsKeyId":"` + key + `","Sensitive":"hidden-key"}`
				default:
					return nil, fmt.Errorf("unexpected CloudControl request: %+v", input)
				}
				return providerTestHTTPResponse(req, fmt.Sprintf(`{"ResponseMetadata":{"Region":"cn-beijing"},"Result":{"TypeName":%q,"ResourceDescription":{"Identifier":%q,"Properties":%q}}}`, input.TypeName, input.Identifier, properties)), nil
			case "DescribeKey":
				var input struct{ KeyID string }
				if err := json.NewDecoder(req.Body).Decode(&input); err != nil || input.KeyID != key {
					return nil, fmt.Errorf("unexpected Volcengine KMS request")
				}
				id, name := key, "managed_ebs_key"
				if ebsMode == "managed-ring" {
					name = "service-generated"
				}
				if ebsMode == "foreign-key" {
					id = "different"
				}
				return providerTestHTTPResponse(req, fmt.Sprintf(`{"ResponseMetadata":{"Region":"cn-beijing"},"Result":{"Key":{"ID":%q,"KeyName":%q,"Trn":%q}}}`, id, name, "trn:kms:cn-beijing:"+account+":keyrings/demo/keys/"+name)), nil
			case "QueryKeyring":
				if req.Method != "GET" || req.URL.Query().Get("KeyringName") != "demo" {
					return nil, fmt.Errorf("unexpected keyring selector")
				}
				ringType := "ManagedKeyring"
				if ebsMode == "direct" {
					ringType = "CustomKeyring"
				}
				return providerTestHTTPResponse(req, `{"Result":{"Keyring":{"KeyringName":"demo","KeyringType":"`+ringType+`","TRN":"trn:kms:cn-beijing:`+account+`:keyrings/demo"}}}`), nil
			case "DescribeResourceType":
				const snapshotType = "Volcengine::StorageEBS::Snapshot"
				if req.URL.Query().Get("TypeName") != snapshotType {
					return nil, fmt.Errorf("unexpected CloudControl schema query: %s", req.URL)
				}
				return providerTestHTTPResponse(req, fmt.Sprintf(`{"ResponseMetadata":{"Region":"cn-beijing"},"Result":{"TypeName":%q,"Schema":{"typeName":%q,"properties":{"SnapshotId":{"type":"string"},"KmsKeyId":{"type":"string","description":"hidden-key"}},"writeOnlyProperties":["/properties/KmsKeyId"]}}}`, snapshotType, snapshotType)), nil
			}
		}
		return nil, fmt.Errorf("unexpected disk request: %s %s", req.Method, req.URL)
	})
	base := config.Profile{Credential: config.Credential{Source: "env"}, Scopes: config.Scopes{Accounts: []string{account}}}
	evsProfile := base
	evsProfile.Scopes = config.Scopes{Projects: []string{project}}
	for _, tc := range []struct {
		adapter                     provider.Adapter
		operation, region, kind, id string
		encrypted                   any
		evidence                    string
		manager                     any
	}{
		{&alibabaAdapter{name: "test", profile: base}, provider.AlibabaDiskPostureOperation, "cn-hangzhou", "disk", "d-test", false, "collected", nil},
		{&alibabaAdapter{name: "test", profile: base}, provider.AlibabaDiskPostureOperation, "cn-hangzhou", "disk", "d-missing", nil, "unavailable", nil},
		{&alibabaAdapter{name: "test", profile: base}, provider.AlibabaDiskPostureOperation, "cn-hangzhou", "disk", "d-encrypted", true, "collected", "platform"},
		{&huaweiAdapter{name: "test", profile: evsProfile}, provider.HuaweiSnapshotPostureOperation, "cn-north-4", "snapshot", "snap-test", true, "collected", nil},
		{&huaweiAdapter{name: "test", profile: evsProfile}, provider.HuaweiSnapshotPostureOperation, "cn-north-4", "snapshot", "snap-standard", true, "collected", "customer"},
		{&tencentAdapter{name: "test", profile: base}, provider.TencentDiskPostureOperation, "ap-guangzhou", "disk", "disk-test", true, "collected", "platform"},
		{&volcengineAdapter{name: "test", profile: base}, provider.VolcengineSnapshotPostureOperation, "cn-beijing", "snapshot", "snap-test", nil, "not_collected", nil},
		{&volcengineAdapter{name: "test", profile: base}, provider.VolcengineDiskPostureOperation, "cn-beijing", "disk", "vol-encrypted", true, "collected", "platform"},
	} {
		t.Run(tc.operation+"/"+tc.id, func(t *testing.T) {
			req := provider.NativeRequest{Operation: tc.operation, Region: tc.region, Params: map[string]any{tc.kind + "_id": tc.id}}
			if tc.operation == provider.HuaweiSnapshotPostureOperation {
				req.Params["project_id"] = project
			}
			page, err := tc.adapter.NativeRead(context.Background(), req)
			if err != nil || page.Incomplete != nil || len(page.Rows) != 1 {
				t.Fatalf("unexpected native disk result: %+v, %v", page, err)
			}
			attrs := page.Rows[0]["attributes"].(map[string]any)
			evidence := attrs["evidence"].(map[string]any)
			body, _ := json.Marshal(page.Rows[0])
			if attrs["encrypted"] != tc.encrypted || evidence["encrypted"] != tc.evidence || attrs["encryption_key_manager"] != tc.manager || strings.Contains(string(body), "hidden-key") || strings.Contains(string(body), key) {
				t.Fatalf("unexpected disk evidence: %s", body)
			}
			if tc.id == "snap-standard" && (page.Requests != 3 || attrs["snapshot_category"] != "standard" || attrs["encryption_algorithm"] != "AES-256" || attrs["encryption_key_reference_present"] != true) {
				t.Fatalf("unexpected Huawei standard snapshot metadata: %s, requests=%d", body, page.Requests)
			}
			if tc.operation == provider.VolcengineSnapshotPostureOperation {
				schema, _ := attrs["encryption_schema"].(map[string]string)
				if page.Requests != 4 || evidence["encryption_schema"] != "collected" ||
					schema["encrypted"] != "not_declared" || schema["kms_key_reference"] != "write_only" {
					t.Fatalf("unexpected CloudControl schema evidence: %s, requests=%d", body, page.Requests)
				}
			}
		})
	}
	volc := &volcengineAdapter{name: "test", profile: base}
	request := provider.NativeRequest{Operation: provider.VolcengineDiskPostureOperation, Region: "cn-beijing", RequestBudget: 3, Params: map[string]any{"disk_id": "vol-encrypted"}}
	page, err := volc.NativeRead(context.Background(), request)
	if err != nil || page.Incomplete == nil || page.Incomplete.Code != "query_budget_exceeded" || len(page.Rows) != 1 || page.Requests != 3 {
		t.Fatalf("Volcengine budget dropped CloudControl evidence: %+v %v", page, err)
	}
	attrs := page.Rows[0]["attributes"].(map[string]any)
	if attrs["encrypted"] != true || attrs["encryption_key_manager"] != nil {
		t.Fatalf("missing key budget produced an incorrect verdict: %+v", attrs)
	}
	for _, tc := range []struct {
		mode     string
		manager  any
		requests int
		partial  bool
	}{
		{"direct", "customer", 4, false}, // Customer key with the same name as the EBS default.
		{"managed-ring", "platform", 4, false},
		{"foreign-key", nil, 3, true},
	} {
		ebsMode = tc.mode
		request.RequestBudget = 4
		page, err := volc.NativeRead(context.Background(), request)
		if err != nil || len(page.Rows) != 1 || page.Requests != tc.requests || (page.Incomplete != nil) != tc.partial {
			t.Fatalf("%s EBS and KMS response: %+v %v", tc.mode, page, err)
		}
		attrs := page.Rows[0]["attributes"].(map[string]any)
		if attrs["encrypted"] != true || attrs["encryption_key_manager"] != tc.manager || strings.Contains(fmt.Sprint(attrs), key) {
			t.Fatalf("%s key ownership: %+v", tc.mode, attrs)
		}
	}
	ebsMode = "direct"
	unencrypted, err := volc.NativeRead(context.Background(), provider.NativeRequest{Operation: provider.VolcengineSnapshotPostureOperation, Region: "cn-beijing", Params: map[string]any{"snapshot_id": "snap-test"}})
	if err != nil || len(unencrypted.Rows) != 1 || unencrypted.Requests != 2 || unencrypted.Rows[0]["attributes"].(map[string]any)["encrypted"] != false {
		t.Fatalf("direct EBS snapshot: %+v %v", unencrypted, err)
	}
	a := &tencentAdapter{name: "test", profile: base}
	if _, err := a.NativeRead(context.Background(), provider.NativeRequest{Operation: provider.TencentSnapshotPostureOperation, Region: "ap-guangzhou", Params: map[string]any{"snapshot_id": "snap-test"}}); !hasProviderErrorCode(err, "invalid_provider_response") {
		t.Fatalf("different snapshot was accepted: %v", err)
	}
}
