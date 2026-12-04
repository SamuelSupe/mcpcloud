package providers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	aliecs "github.com/aliyun/alibaba-cloud-sdk-go/services/ecs"
	"github.com/huaweicloud/huaweicloud-sdk-go-v3/core/sdkerr"
	evs "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/evs/v2"
	evsmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/evs/v2/model"
	evsregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/evs/v2/region"
	tencent "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	tcprofile "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/profile"
	"github.com/volcengine/volcengine-go-sdk/service/storageebs"
	"github.com/volcengine/volcengine-go-sdk/volcengine/request"
	"github.com/volcengine/volcengine-go-sdk/volcengine/response"

	"mcpcloud/internal/config"
	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

func regionalDiskOperations(cloud model.Provider) []provider.Operation {
	service := map[model.Provider]string{model.ProviderAlibaba: "ecs", model.ProviderHuawei: "evs", model.ProviderTencent: "cbs", model.ProviderVolcengine: "storage_ebs"}[cloud]
	var result []provider.Operation
	for _, entry := range provider.ResourcePostureCoverage(cloud) {
		if entry.Kind != "disk" && entry.Kind != "snapshot" {
			continue
		}
		id := entry.Kind + "_id"
		op := operation(entry.Operation, cloud, service, "Read one "+entry.Kind+"'s supported configuration and resource relationships", detailParameters(id))
		op.RequestsPerRead = 2
		switch cloud {
		case model.ProviderAlibaba:
			op.RequestsPerRead = 4
		case model.ProviderVolcengine:
			op.RequestsPerRead = 5
		case model.ProviderTencent:
			op.RequestsPerRead = 3
		case model.ProviderHuawei:
			op.Parameters = detailParameters(id, "project_id")
			op.RequestsPerRead = 2
			if entry.Kind == "snapshot" {
				op.RequestsPerRead = 3
			}
		}
		op.Permissions = entry.Permissions
		for _, field := range entry.Fields {
			op.ResultFields = append(op.ResultFields, "attributes."+field)
		}
		op.ResultFields = append(op.ResultFields, "attributes.evidence")
		result = append(result, op)
	}
	return result
}

type regionalDiskRead struct {
	operation provider.Operation
	target    groupRuleTarget
	kind      string
	id        string
}

func planRegionalDiskRead(profile config.Profile, name string, cloud model.Provider, req provider.NativeRequest) (regionalDiskRead, error) {
	for _, op := range regionalDiskOperations(cloud) {
		if op.Name != req.Operation {
			continue
		}
		if err := op.ValidateParams(req.Params); err != nil {
			return regionalDiskRead{}, deepParameterError(op.Name, err)
		}
		if req.PageToken != "" {
			return regionalDiskRead{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "detail read returns one resource"}
		}
		if req.RequestBudget == 1 && cloud != model.ProviderHuawei {
			return regionalDiskRead{}, &provider.Error{Code: "query_budget_exceeded", Operation: op.Name, Message: "insufficient request budget for disk evidence"}
		}
		kind := "disk"
		if _, ok := op.Parameters["snapshot_id"]; ok {
			kind = "snapshot"
		}
		id, err := nativeLiteral(req.Params, kind+"_id")
		if err != nil || !cloudRegionPattern.MatchString(id) {
			return regionalDiskRead{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected an exact resource ID"}
		}
		region, err := exactDetailRegion(req.Region, profile.Regions, op.Name)
		if err != nil {
			return regionalDiskRead{}, err
		}
		var scope string
		if cloud == model.ProviderHuawei {
			project, _ := nativeLiteral(req.Params, "project_id")
			scope, err = exactDetailScope(profile.Scopes.Projects, project, op.Name, "project_id")
		} else {
			scope, err = singleDetailAccount(profile, op.Name)
		}
		return regionalDiskRead{op, groupRuleTarget{cloud: cloud, profile: name, op: op.Name, region: region, account: scope}, kind, id}, err
	}
	return regionalDiskRead{}, &provider.Error{Code: "operation_not_registered", Operation: req.Operation, Message: "disk operation is not registered"}
}

func (r regionalDiskRead) row(id, name, nativeType string, encrypted *bool, keyPresent bool) (map[string]any, error) {
	if id == "" {
		return nil, deepNotFound(r.operation.Name, r.kind)
	}
	if r.id != id {
		return nil, r.target.invalidResponse("disk service returned a different resource")
	}
	row := newDeepDetailRow(r.target.cloud, r.target.profile, id, name, r.operation.Service, nativeType, "compute", r.kind, r.target.region, r.target.account)
	attrs := row["attributes"].(map[string]any)
	evidence := map[string]any{"encrypted": "unavailable", "encryption_key_manager": "not_collected"}
	attrs["evidence"] = evidence
	if encrypted != nil {
		attrs["encrypted"], evidence["encrypted"] = *encrypted, "collected"
		if !*encrypted {
			evidence["encryption_key_manager"] = "not_applicable"
		}
	}
	if keyPresent && (encrypted == nil || *encrypted) {
		attrs["encryption_key_reference_present"] = true
	}
	return row, nil
}

func (a *alibabaAdapter) readRegionalDisk(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	r, err := planRegionalDiskRead(a.profile, a.name, a.Provider(), req)
	if err != nil {
		return provider.Page{}, err
	}
	verified, err := openVerifiedRegionalClient(ctx, a.openGroupRules, r.target)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	signed := verified.(alibabaGroupRuleClient)
	ids, _ := json.Marshal([]string{r.id})
	page := provider.Page{Requests: 2}
	type diskEvidence struct {
		DiskId, SnapshotId, DiskName, SnapshotName, RegionId, InstanceId, SourceDiskId, SourceSnapshotId, KMSKeyId string
		Encrypted                                                                                                  *bool
		Attachments                                                                                                struct{ Attachment []struct{ InstanceId string } }
	}
	var values []diskEvidence
	if r.kind == "snapshot" {
		read := aliecs.CreateDescribeSnapshotsRequest()
		read.Scheme, read.RegionId, read.SnapshotIds = "https", r.target.region, string(ids)
		setAlibabaTimeout(ctx, read.RpcRequest)
		out := aliecs.CreateDescribeSnapshotsResponse()
		if err := signed.client.DoAction(read, out); err != nil {
			return page, signed.apiError(ctx, err)
		}
		var response struct {
			Snapshots struct{ Snapshot []diskEvidence }
		}
		if json.Unmarshal(out.GetHttpContentBytes(), &response) != nil || response.Snapshots.Snapshot == nil {
			return page, r.target.invalidResponse("Alibaba ECS omitted the snapshot list")
		}
		values = response.Snapshots.Snapshot
	} else {
		read := aliecs.CreateDescribeDisksRequest()
		read.Scheme, read.RegionId, read.DiskIds = "https", r.target.region, string(ids)
		setAlibabaTimeout(ctx, read.RpcRequest)
		out := aliecs.CreateDescribeDisksResponse()
		if err := signed.client.DoAction(read, out); err != nil {
			return page, signed.apiError(ctx, err)
		}
		var response struct{ Disks struct{ Disk []diskEvidence } }
		if json.Unmarshal(out.GetHttpContentBytes(), &response) != nil || response.Disks.Disk == nil {
			return page, r.target.invalidResponse("Alibaba ECS omitted the disk list")
		}
		values = response.Disks.Disk
	}
	if len(values) == 0 {
		return page, deepNotFound(r.operation.Name, r.kind)
	}
	if len(values) != 1 || values[0].RegionId != r.target.region {
		return page, r.target.invalidResponse("Alibaba ECS returned an unexpected resource or region")
	}
	value := values[0]
	id, name, typ := value.DiskId, value.DiskName, "ACS::ECS::Disk"
	if r.kind == "snapshot" {
		id, name, typ = value.SnapshotId, value.SnapshotName, "ACS::ECS::Snapshot"
	}
	row, err := r.row(id, name, typ, value.Encrypted, value.KMSKeyId != "")
	if err != nil {
		return page, err
	}
	instances := []string{value.InstanceId}
	for _, attachment := range value.Attachments.Attachment {
		instances = append(instances, attachment.InstanceId)
	}
	setRelated(row, "instance_ids", instances)
	setRelated(row, "volume_ids", []string{value.SourceDiskId})
	setRelated(row, "snapshot_ids", []string{value.SourceSnapshotId})
	page.Rows, page.Scanned = []map[string]any{row}, 1
	cost := 2
	if value.KMSKeyId == "alias/acs/ecs" {
		cost = 0
	}
	r.collectKeyManager(req, &page, row, value.KMSKeyId, cost, func() (string, int, error) {
		return signed.keyManager(ctx, value.KMSKeyId)
	})
	return page, nil
}

func (a *huaweiAdapter) readRegionalDisk(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	r, err := planRegionalDiskRead(a.profile, a.name, a.Provider(), req)
	if err != nil {
		return provider.Page{}, err
	}
	reg, err := evsregion.SafeValueOf(r.target.region)
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_region", Operation: req.Operation, Message: "Huawei EVS SDK does not recognize this region"}
	}
	credential, err := a.huaweiBasicCredential(req.Operation, r.target.account)
	if err != nil {
		return provider.Page{}, err
	}
	config := huaweiHTTPConfig(ctx)
	config.WithHttpRoundTripper(huaweiRDSRequestTransport{ctx})
	client, err := evs.EvsClientBuilder().WithRegion(reg).WithCredential(credential).WithHttpConfig(config).SafeBuild()
	if err != nil {
		return provider.Page{}, huaweiDeepError(req.Operation, err)
	}
	service := evs.NewEvsClient(client)
	page := provider.Page{Requests: 1}
	var id, name, typ, project string
	var metadata map[string]any
	var encrypted *bool
	var key string
	var category, algorithm string
	var volumes, snapshots, instances []string
	if r.kind == "snapshot" {
		request := &evsmodel.ShowSnapshotRequest{SnapshotId: r.id}
		out, err := service.ShowSnapshot(request)
		if err != nil {
			var upstream *sdkerr.ServiceResponseError
			if !errors.As(err, &upstream) || upstream.StatusCode != http.StatusNotFound {
				return page, huaweiScopedReadError(ctx, req.Operation, "EVS snapshot", err)
			}
			if req.RequestBudget == 1 {
				return page, &provider.Error{Code: "query_budget_exceeded", Operation: req.Operation, ResourceID: r.id, Message: "no remaining request to check the standard EVS snapshot API"}
			}
			page.Requests++
			// The pinned EVS SDK has the legacy request but no standard snapshot method.
			definition := evs.GenReqDefForShowSnapshot()
			definition.Path = "/v5/{project_id}/snapshots/{snapshot_id}"
			definition.Response = new(huaweiStandardSnapshotResponse)
			data, err := client.Sync(request, definition)
			if err != nil {
				return page, huaweiScopedReadError(ctx, req.Operation, "EVS snapshot", err)
			}
			value := data.(*huaweiStandardSnapshotResponse).Snapshot
			if value == nil || value.ProjectID != r.target.account {
				return page, r.target.invalidResponse("Huawei EVS standard snapshot did not match the selected project")
			}
			id, name, typ, project = value.ID, value.Name, "evs.snapshots", value.ProjectID
			volumes, encrypted, key = []string{value.VolumeID}, value.Encrypted, value.CMKID
			category, algorithm = value.Category, value.EncryptAlgorithm
		} else if out.Snapshot != nil {
			value := out.Snapshot
			id, name, typ, project = deref(value.Id), deref(value.Name), "evs.snapshots", deref(value.OsExtendedSnapshotAttributesprojectId)
			if value.Metadata != nil {
				metadata, _ = (*value.Metadata).(map[string]any)
			}
			volumes = []string{deref(value.VolumeId)}
		}
	} else {
		out, err := service.ShowVolume(&evsmodel.ShowVolumeRequest{VolumeId: r.id})
		if err != nil {
			return page, huaweiScopedReadError(ctx, req.Operation, "EVS disk", err)
		}
		if out.Volume != nil {
			value := out.Volume
			id, name, typ, project = value.Id, value.Name, "evs.volumes", value.OsVolTenantAttrtenantId
			metadata, encrypted = value.Metadata, value.Encrypted
			snapshots = []string{value.SnapshotId}
			for _, attachment := range value.Attachments {
				instances = append(instances, attachment.ServerId)
			}
		}
	}
	if project != "" && project != r.target.account {
		return page, r.target.invalidResponse("Huawei EVS returned a resource outside the selected project")
	}
	if flag := fmt.Sprint(metadata["__system__encrypted"]); encrypted == nil && (flag == "0" || flag == "1") {
		value := flag == "1"
		encrypted = &value
	}
	if key == "" {
		key, _ = metadata["__system__cmkid"].(string)
	}
	row, err := r.row(id, name, typ, encrypted, key != "")
	if err != nil {
		return page, err
	}
	setRelated(row, "volume_ids", volumes)
	setRelated(row, "snapshot_ids", snapshots)
	setRelated(row, "instance_ids", instances)
	attrs := row["attributes"].(map[string]any)
	if category == "standard" || category == "flash" {
		attrs["snapshot_category"] = category
	}
	if algorithm != "" {
		attrs["encryption_algorithm"] = algorithm
	}
	page.Rows, page.Scanned = []map[string]any{row}, 1
	r.collectKeyManager(req, &page, row, key, 1, func() (string, int, error) {
		return r.target.huaweiKeyManager(ctx, credential, key)
	})
	return page, nil
}

type huaweiStandardSnapshotResponse struct {
	Snapshot *struct {
		ID               string `json:"id"`
		Name             string `json:"name"`
		ProjectID        string `json:"project_id"`
		VolumeID         string `json:"volume_id"`
		Encrypted        *bool  `json:"encrypted"`
		CMKID            string `json:"cmk_id"`
		Category         string `json:"category"`
		EncryptAlgorithm string `json:"encrypt_algorithm"`
	} `json:"snapshot"`
	HttpStatusCode int `json:"-"`
}

func huaweiScopedReadError(ctx context.Context, op, resource string, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var upstream *sdkerr.ServiceResponseError
	if errors.As(err, &upstream) {
		switch upstream.StatusCode {
		case http.StatusNotFound:
			return deepNotFound(op, resource)
		case http.StatusForbidden:
			return &provider.Error{Code: "permission_denied", Operation: op, Message: "Huawei denied the " + resource + " read"}
		}
	}
	return huaweiSourceError(op, err)
}

func (a *tencentAdapter) readRegionalDisk(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	r, err := planRegionalDiskRead(a.profile, a.name, a.Provider(), req)
	if err != nil {
		return provider.Page{}, err
	}
	verified, err := openVerifiedRegionalClient(ctx, a.openGroupRules, r.target)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	cred, err := a.credential()
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	cfg := tcprofile.NewClientProfile()
	cfg.HttpProfile.Endpoint = "cbs.tencentcloudapi.com"
	cfg.NetworkFailureMaxRetries, cfg.RateLimitExceededMaxRetries = 0, 0
	client := tencent.NewCommonClient(cred, r.target.region, cfg)
	action, idKey := "DescribeDisks", "DiskIds"
	if r.kind == "snapshot" {
		action, idKey = "DescribeSnapshots", "SnapshotIds"
	}
	type diskEvidence struct {
		DiskId, DiskName, SnapshotId, SnapshotName, InstanceId, KmsKeyId string
		InstanceIdList                                                   []string
		Encrypt                                                          *bool
		EncryptType                                                      string
	}
	var response struct{ DiskSet, SnapshotSet []diskEvidence }
	page := provider.Page{Requests: 2}
	if err := verified.(tencentGroupRuleClient).send(ctx, client, "cbs", "2017-03-12", action, map[string]any{idKey: []string{r.id}}, &response); err != nil {
		return page, err
	}
	items := response.DiskSet
	if r.kind == "snapshot" {
		items = response.SnapshotSet
	}
	if len(items) != 1 {
		if items != nil && len(items) == 0 {
			return page, deepNotFound(req.Operation, r.kind)
		}
		return page, r.target.invalidResponse("Tencent CBS did not return exactly one matching resource")
	}
	item := items[0]
	id, name, typ := item.DiskId, item.DiskName, "QCS::CBS::Disk"
	if r.kind == "snapshot" {
		id, name, typ = item.SnapshotId, item.SnapshotName, "QCS::CBS::Snapshot"
	}
	row, err := r.row(id, name, typ, item.Encrypt, item.KmsKeyId != "")
	if err != nil {
		return page, err
	}
	if r.kind == "snapshot" {
		setRelated(row, "volume_ids", []string{item.DiskId})
	} else {
		setRelated(row, "instance_ids", append(item.InstanceIdList, item.InstanceId))
		if item.EncryptType == "ENCRYPT_V1" || item.EncryptType == "ENCRYPT_V2" {
			row["attributes"].(map[string]any)["encryption_generation"] = item.EncryptType
		}
	}
	page.Rows, page.Scanned = []map[string]any{row}, 1
	r.collectKeyManager(req, &page, row, item.KmsKeyId, 1, func() (string, int, error) {
		return verified.(tencentGroupRuleClient).keyManager(ctx, cred, r.target.region, item.KmsKeyId)
	})
	return page, nil
}

func (a *volcengineAdapter) readRegionalDisk(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	r, err := planRegionalDiskRead(a.profile, a.name, a.Provider(), req)
	if err != nil {
		return provider.Page{}, err
	}
	verified, err := openVerifiedRegionalClient(ctx, a.openGroupRules, r.target)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	sess, err := a.session(r.target.region, req.Operation)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	sess.Config.HTTPClient = &http.Client{Transport: setupContextTransport{ctx, http.DefaultTransport}}
	client := storageebs.New(sess)
	page := provider.Page{Requests: 2}
	// The published EBS CSI response model includes encryption fields omitted by the pinned SDK.
	type ebsItem struct {
		VolumeId, SnapshotId, VolumeName, SnapshotName, SourceSnapshotId, InstanceId, KMSKeyId string
		Encrypted                                                                              *bool
	}
	var result struct {
		Metadata           *response.ResponseMetadata
		TotalCount         *int
		Volumes, Snapshots []ebsItem
	}
	var read *request.Request
	typ := "Volcengine::StorageEBS::Volume"
	if r.kind == "snapshot" {
		typ = "Volcengine::StorageEBS::Snapshot"
		read, _ = client.DescribeSnapshotsRequest(&storageebs.DescribeSnapshotsInput{SnapshotIds: []*string{&r.id}})
	} else {
		read, _ = client.DescribeVolumesRequest(&storageebs.DescribeVolumesInput{VolumeIds: []*string{&r.id}})
	}
	read.Data = &result
	read.SetContext(ctx)
	if err := read.Send(); err != nil {
		return page, verified.(volcengineGroupRuleClient).apiError(ctx, err)
	}
	items := result.Volumes
	if r.kind == "snapshot" {
		items = result.Snapshots
	}
	if len(items) > 1 || (result.TotalCount != nil && *result.TotalCount != len(items)) || (result.Metadata != nil && result.Metadata.Region != "" && result.Metadata.Region != r.target.region) {
		return page, r.target.invalidResponse("EBS returned an inconsistent result or region")
	}
	if len(items) == 0 {
		return page, deepNotFound(r.operation.Name, r.kind)
	}
	item := items[0]
	id, name, related, instance := item.VolumeId, item.VolumeName, item.SourceSnapshotId, item.InstanceId
	if r.kind == "snapshot" {
		id, name, related = item.SnapshotId, item.SnapshotName, item.VolumeId
	}
	row, err := r.row(id, name, typ, item.Encrypted, item.KMSKeyId != "")
	if err != nil {
		return page, err
	}
	if r.kind == "snapshot" {
		setRelated(row, "volume_ids", []string{related})
	} else {
		setRelated(row, "snapshot_ids", []string{related})
		setRelated(row, "instance_ids", []string{instance})
	}
	page.Rows, page.Scanned = []map[string]any{row}, 1
	signed := verified.(volcengineGroupRuleClient)
	if item.Encrypted != nil && (!*item.Encrypted || item.KMSKeyId != "") {
		if *item.Encrypted {
			r.verifyVolcengineEBSKey(ctx, req, &page, row, item.KMSKeyId, sess, signed)
		}
	} else {
		if item.Encrypted == nil {
			row["attributes"].(map[string]any)["evidence"].(map[string]any)["encrypted"] = "not_collected"
		}
		r.collectVolcengineDiskEncryption(ctx, req, &page, row, typ, item.KMSKeyId, sess, signed)
	}
	return page, nil
}
