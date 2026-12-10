package huawei

import (
	"context"
	"errors"
	"github.com/huaweicloud/huaweicloud-sdk-go-v3/core/sdkerr"
	cce "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/cce/v3"
	ccemodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/cce/v3/model"
	cceregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/cce/v3/region"
	rds "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/rds/v3"
	rdsmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/rds/v3/model"
	rdsregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/rds/v3/region"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providerkit"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type huaweiRDSDetailAPI interface {
	ListInstances(*rdsmodel.ListInstancesRequest) (*rdsmodel.ListInstancesResponse, error)
}

type huaweiCCEDetailAPI interface {
	ShowCluster(*ccemodel.ShowClusterRequest) (*ccemodel.ShowClusterResponse, error)
}

var callHuaweiRDSDetail = func(client huaweiRDSDetailAPI, request *rdsmodel.ListInstancesRequest) (*rdsmodel.ListInstancesResponse, error) {
	return client.ListInstances(request)
}

var callHuaweiCCEDetail = func(client huaweiCCEDetailAPI, request *ccemodel.ShowClusterRequest) (*ccemodel.ShowClusterResponse, error) {
	return client.ShowCluster(request)
}

func (a *huaweiAdapter) readDeepDetail(ctx context.Context, request provider.NativeRequest, spec shared.DeepDetailSpec) (provider.Page, error) {
	if err := shared.ValidateDeepDetailRequest(spec, request); err != nil {
		return provider.Page{}, err
	}
	projectRaw, err := shared.NativeIdentifier(request.Params, "project_id")
	if err != nil {
		return provider.Page{}, shared.DeepParameterError(spec.Operation, err)
	}
	project, err := shared.ExactDetailScope(a.profile.Scopes.Projects, projectRaw, spec.Operation, "project_id")
	if err != nil {
		return provider.Page{}, err
	}
	regionID, err := shared.ExactDetailRegion(request.Region, a.profile.Regions, spec.Operation)
	if err != nil {
		return provider.Page{}, err
	}
	if spec.Domain == "database" {
		instanceID, err := shared.NativeIdentifier(request.Params, "instance_id")
		if err != nil {
			return provider.Page{}, shared.DeepParameterError(spec.Operation, err)
		}
		region, err := rdsregion.SafeValueOf(regionID)
		if err != nil {
			return provider.Page{}, &provider.Error{Code: "invalid_region", Operation: spec.Operation, Message: err.Error()}
		}
		credential, err := a.huaweiBasicCredential(spec.Operation, project)
		if err != nil {
			return provider.Page{}, err
		}
		hc, err := rds.RdsClientBuilder().WithRegion(region).WithCredential(credential).WithHttpConfig(huaweiHTTPConfig(ctx)).SafeBuild()
		if err != nil {
			return provider.Page{}, &provider.Error{Code: "authentication_error", Operation: spec.Operation, Message: err.Error()}
		}
		var client huaweiRDSDetailAPI = rds.NewRdsClient(hc)
		limit := int32(1)
		response, err := callHuaweiRDSDetail(client, &rdsmodel.ListInstancesRequest{Id: &instanceID, Limit: &limit})
		if err != nil {
			return provider.Page{}, huaweiDeepError(spec.Operation, err)
		}
		if response != nil && response.Instances != nil {
			for _, instance := range *response.Instances {
				if instance.Id == instanceID {
					return shared.OneDeepDetailPage(a.huaweiRDSDetailRow(instance, project)), nil
				}
			}
		}
		return provider.Page{Requests: 1}, shared.DeepNotFound(spec.Operation, spec.Kind)
	}
	clusterID, err := shared.NativeIdentifier(request.Params, "cluster_id")
	if err != nil || !shared.CloudRegionPattern.MatchString(clusterID) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: spec.Operation, Message: "cluster_id must be a single path-safe cluster identifier"}
	}
	region, err := cceregion.SafeValueOf(regionID)
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_region", Operation: spec.Operation, Message: err.Error()}
	}
	credential, err := a.huaweiBasicCredential(spec.Operation, project)
	if err != nil {
		return provider.Page{}, err
	}
	httpConfig := huaweiHTTPConfig(ctx).WithHttpRoundTripper(huaweiRDSRequestTransport{ctx})
	hc, err := cce.CceClientBuilder().WithRegion(region).WithCredential(credential).WithHttpConfig(httpConfig).SafeBuild()
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "authentication_error", Operation: spec.Operation, Message: err.Error()}
	}
	client := cce.NewCceClient(hc)
	response, err := callHuaweiCCEDetail(client, &ccemodel.ShowClusterRequest{ClusterId: clusterID})
	if err != nil {
		return provider.Page{}, huaweiDeepError(spec.Operation, err)
	}
	if response == nil || response.Metadata == nil || shared.Deref(response.Metadata.Uid) != clusterID {
		return provider.Page{Requests: 1}, shared.DeepNotFound(spec.Operation, spec.Kind)
	}
	page := shared.OneDeepDetailPage(a.huaweiCCEDetailRow(response, regionID, project))
	collectCCEAudit(ctx, client, request, clusterID, &page)
	if response.Spec != nil {
		target := shared.GroupRuleTarget{Op: spec.Operation, Region: regionID, Account: project}
		e := shared.NewControlPlaneEvidence(ctx, request, clusterID, &page)
		collectCCEKey(e, target, response.Spec, credential)
		a.collectCCESources(e, target, response.Spec, credential)
	}
	return page, nil
}

func collectCCEAudit(ctx context.Context, client *cce.CceClient, request provider.NativeRequest, cluster string, page *provider.Page) {
	row := page.Rows[0]
	state := shared.AuditBatchEvidence(row)
	state["audit_enabled"], state["audit_log_retention_days"] = "not_collected", "not_collected"
	fail := func(err error) {
		page.Incomplete = shared.AuditReadIssue(request.Operation, cluster, "could not collect CCE control plane audit configuration", err)
		state["audit_enabled"], state["audit_log_retention_days"] = shared.StorageEvidenceState(page.Incomplete), shared.StorageEvidenceState(page.Incomplete)
	}
	if err := ctx.Err(); err != nil {
		fail(err)
		return
	}
	if request.RequestBudget > 0 && page.Requests >= request.RequestBudget {
		page.Incomplete = &provider.Error{Code: "query_budget_exceeded", Operation: request.Operation, ResourceID: cluster, Message: "no remaining request for CCE control plane audit configuration"}
		return
	}
	logType := ccemodel.GetShowClusterConfigRequestTypeEnum().AUDIT
	page.Requests++
	result, err := client.ShowClusterConfig(&ccemodel.ShowClusterConfigRequest{ClusterId: cluster, Type: &logType})
	if err != nil {
		fail(huaweiScopedReadError(ctx, request.Operation, cluster, err))
		return
	}
	var audit *ccemodel.ClusterLogConfigLogConfigs
	if result != nil && result.LogConfigs != nil {
		for _, item := range *result.LogConfigs {
			if shared.Deref(item.Name) != "audit" {
				continue
			}
			if audit != nil {
				fail(&provider.Error{Code: "invalid_provider_response", Message: "CCE returned multiple audit configurations"})
				return
			}
			audit = &item
		}
	}
	if audit == nil || audit.Enable == nil || (audit.Type != nil && audit.Type.Value() != "audit") {
		fail(&provider.Error{Code: "invalid_provider_response", Message: "CCE did not return the control plane audit switch"})
		return
	}
	shared.SetPostureBool(row, "audit_enabled", audit.Enable)
	state["audit_enabled"], state["audit_log_retention_days"] = "collected", "unavailable"
	if result.TtlInDays != nil && *result.TtlInDays >= 0 && *result.TtlInDays <= 30 {
		shared.SetPosture(row, "audit_log_retention_days", *result.TtlInDays)
		state["audit_log_retention_days"] = "collected"
	}
}

func (a *huaweiAdapter) huaweiCCEClient(ctx context.Context, request provider.NativeRequest, op, cursorMsg string) (*cce.CceClient, string, string, string, error) {
	if err := (provider.Operation{Name: op, Parameters: shared.DetailParameters("project_id", "cluster_id")}).ValidateParams(request.Params); err != nil {
		return nil, "", "", "", err
	}
	projectRaw, err := shared.NativeIdentifier(request.Params, "project_id")
	if err != nil {
		return nil, "", "", "", shared.DeepParameterError(op, err)
	}
	project, err := shared.ExactDetailScope(a.profile.Scopes.Projects, projectRaw, op, "project_id")
	if err != nil {
		return nil, "", "", "", err
	}
	clusterID, err := shared.NativeIdentifier(request.Params, "cluster_id")
	if err != nil || clusterID == "" {
		return nil, "", "", "", &provider.Error{Code: "missing_parameter", Operation: op, Message: "parameter cluster_id is required"}
	}
	if !shared.CloudRegionPattern.MatchString(clusterID) {
		return nil, "", "", "", &provider.Error{Code: "invalid_parameter", Operation: op, Message: "cluster_id must be a single path-safe cluster identifier"}
	}
	if cursorMsg != "" && request.PageToken != "" {
		return nil, "", "", "", &provider.Error{Code: "cursor_not_supported", Operation: op, Message: cursorMsg}
	}
	regionID, err := shared.ExactDetailRegion(request.Region, a.profile.Regions, op)
	if err != nil {
		return nil, "", "", "", err
	}
	region, err := cceregion.SafeValueOf(regionID)
	if err != nil {
		return nil, "", "", "", &provider.Error{Code: "invalid_region", Operation: op, Message: err.Error()}
	}
	credential, err := a.huaweiBasicCredential(op, project)
	if err != nil {
		return nil, "", "", "", err
	}
	hc, err := cce.CceClientBuilder().WithRegion(region).WithCredential(credential).WithHttpConfig(huaweiHTTPConfig(ctx)).SafeBuild()
	if err != nil {
		return nil, "", "", "", &provider.Error{Code: "authentication_error", Operation: op, Message: err.Error()}
	}
	return cce.NewCceClient(hc), project, clusterID, regionID, nil
}

func (a *huaweiAdapter) listCCENodes(ctx context.Context, request provider.NativeRequest) (provider.Page, error) {
	client, project, clusterID, regionID, err := a.huaweiCCEClient(ctx, request, huaweiCCENodesOperation, "")
	if err != nil {
		return provider.Page{}, err
	}
	limit := request.Limit
	if limit <= 0 || limit > 2000 {
		limit = 100
	}
	limit32 := int32(limit)
	apiRequest := &ccemodel.ListNodesRequest{ClusterId: clusterID, Limit: &limit32}
	if request.PageToken != "" {
		apiRequest.Marker = &request.PageToken
	}
	response, err := client.ListNodes(apiRequest)
	if err != nil {
		return provider.Page{}, huaweiDeepError(huaweiCCENodesOperation, err)
	}
	rows := []map[string]any{}
	if response != nil && response.Items != nil {
		for _, node := range *response.Items {
			if node.Metadata == nil || node.Metadata.Uid == nil {
				continue
			}
			name := ""
			if node.Metadata.Name != nil {
				name = *node.Metadata.Name
			}
			row := shared.NewDeepDetailRow(a.Provider(), a.name, *node.Metadata.Uid, name, "cce", "CCE::Node", "kubernetes", "node", regionID, project)
			attrs := row["attributes"].(map[string]any)
			if node.Metadata.OwnerReferences != nil {
				if node.Metadata.OwnerReferences.NodepoolID != nil {
					attrs["node_pool_id"] = *node.Metadata.OwnerReferences.NodepoolID
				}
				if node.Metadata.OwnerReferences.NodepoolName != nil {
					attrs["node_pool_name"] = *node.Metadata.OwnerReferences.NodepoolName
				}
			}
			if node.Status != nil {
				if node.Status.Phase != nil {
					row["state"] = strings.ToLower(node.Status.Phase.Value())
				}
				if node.Status.ServerId != nil {
					attrs["server_id"] = *node.Status.ServerId
				}
				if node.Status.ConfigurationUpToDate != nil {
					attrs["configuration_up_to_date"] = *node.Status.ConfigurationUpToDate
				}
			}
			rows = append(rows, row)
		}
	}
	next := ""
	if response != nil && response.PageInfo != nil && response.PageInfo.NextMarker != nil {
		next = *response.PageInfo.NextMarker
	}
	return provider.Page{Rows: rows, NextToken: next, Scanned: len(rows), Requests: 1}, nil
}

func huaweiDeepError(operation string, err error) error {
	return &provider.Error{Code: "huawei_api_error", Operation: operation, Message: err.Error(), Retryable: shared.ContainsAny(strings.ToLower(err.Error()), "throttl", "timeout")}
}

// Preserve missing fields in list responses where the SDK would substitute a zero value.
type huaweiRDSPostureInstance struct {
	rdsmodel.InstanceResponse
	ProjectID        string  `json:"project_id"`
	EnableSSL        *bool   `json:"enable_ssl"`
	DiskEncryptionID *string `json:"disk_encryption_id"`
	Backup           *struct {
		KeepDays *int32 `json:"keep_days"`
	} `json:"backup_strategy"`
}

type huaweiRDSPostureResponse struct {
	Instances      *[]huaweiRDSPostureInstance `json:"instances"`
	TotalCount     *int32                      `json:"total_count"`
	HttpStatusCode int                         `json:"-"`
}

type huaweiRDSRequestTransport struct{ ctx context.Context }

func (t huaweiRDSRequestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return providerkit.NoRedirectTransport(providerkit.SafeTransport(), false).RoundTrip(req.WithContext(t.ctx))
}

func (a *huaweiAdapter) listRDSPosture(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	op := provider.HuaweiDatabasePostureOperation
	if err := shared.DatabasePostureScope(a.profile, "rds", op, req.Accounts); err != nil {
		return provider.Page{}, err
	}
	project, err := shared.ExactDetailScope(a.profile.Scopes.Projects, req.Accounts[0], op, "project_id")
	if err != nil {
		return provider.Page{}, err
	}
	regionID, err := shared.ExactDetailRegion(req.Region, a.profile.Regions, op)
	if err != nil {
		return provider.Page{}, err
	}
	reg, err := rdsregion.SafeValueOf(regionID)
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_region", Operation: op, Message: "Huawei SDK does not recognize the requested RDS region"}
	}
	var offset int64
	if req.PageToken != "" {
		offset, err = strconv.ParseInt(req.PageToken, 10, 32)
		if err != nil || offset <= 0 {
			return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op, Message: "Huawei RDS cursor must be a positive offset"}
		}
	}
	credential, err := a.huaweiBasicCredential(op, project)
	if err != nil {
		return provider.Page{}, err
	}
	// The generated SDK read does not accept a context. Carry it through the
	// signed request so a canceled scan can interrupt a request already in flight.
	httpConfig := huaweiHTTPConfig(ctx)
	requestCtx, cancel := context.WithTimeout(ctx, httpConfig.Timeout)
	defer cancel()
	httpConfig.WithHttpRoundTripper(huaweiRDSRequestTransport{requestCtx})
	client, err := rds.RdsClientBuilder().WithRegion(reg).WithCredential(credential).WithHttpConfig(httpConfig).SafeBuild()
	if err != nil {
		return provider.Page{}, huaweiDeepError(op, err)
	}
	if err := ctx.Err(); err != nil {
		return provider.Page{}, err
	}
	limit, start := nativeHuaweiListLimit(req.Limit, 100), int32(offset)
	definition := rds.GenReqDefForListInstances()
	definition.Response = new(huaweiRDSPostureResponse)
	page := provider.Page{Requests: 1}
	result, err := client.Sync(&rdsmodel.ListInstancesRequest{Limit: &limit, Offset: &start}, definition)
	if ctx.Err() != nil {
		return page, ctx.Err()
	}
	if err != nil {
		var serviceError *sdkerr.ServiceResponseError
		if errors.As(err, &serviceError) && serviceError.StatusCode == http.StatusForbidden {
			return page, &provider.Error{Code: "permission_denied", Operation: op, Message: "Huawei Cloud denied the RDS read"}
		}
		return page, huaweiSourceError(op, err)
	}
	response := result.(*huaweiRDSPostureResponse)
	if response.Instances == nil || response.TotalCount == nil || *response.TotalCount < 0 {
		return page, shared.InvalidDatabaseResponse(op, "Huawei Cloud omitted the RDS list or its total count")
	}
	page.Scanned = len(*response.Instances)
	if next := offset + int64(page.Scanned); next < int64(*response.TotalCount) {
		if page.Scanned == 0 {
			return page, shared.InvalidDatabaseResponse(op, "Huawei Cloud returned an empty RDS page before the end of the list")
		}
		page.NextToken = strconv.FormatInt(next, 10)
	}
	for _, instance := range *response.Instances {
		if instance.Id == "" || instance.Region != regionID || (instance.ProjectID != "" && instance.ProjectID != project) {
			return provider.Page{Requests: 1}, shared.InvalidDatabaseResponse(op, "Huawei Cloud returned an invalid RDS identity or an instance outside the configured project or region")
		}
		row := a.huaweiRDSDetailRow(instance.InstanceResponse, project)
		fields := map[string]any{
			"publicly_accessible": nil, "encryption_enabled": nil, "backup_enabled": nil, "backup_retention_days": nil,
			"transport_encryption_enabled": shared.DatabaseField(instance.EnableSSL),
		}
		if len(instance.PublicIps) > 0 || len(shared.ValueOrZero(instance.PublicDnsNames)) > 0 {
			fields["publicly_accessible"] = true
		} else if instance.PublicIps != nil && (instance.PublicDnsNames != nil || (instance.Datastore != nil && !strings.EqualFold(instance.Datastore.Type.Value(), "SQLServer"))) {
			fields["publicly_accessible"] = false
		}
		if instance.DiskEncryptionID != nil {
			fields["encryption_enabled"] = *instance.DiskEncryptionID != ""
		}
		if instance.Backup != nil && instance.Backup.KeepDays != nil && *instance.Backup.KeepDays >= 0 {
			fields["backup_enabled"], fields["backup_retention_days"] = *instance.Backup.KeepDays > 0, *instance.Backup.KeepDays
		}
		shared.ApplyDatabasePosture(row, fields)
		page.Rows = append(page.Rows, row)
	}
	return page, nil
}

func (a *huaweiAdapter) huaweiRDSDetailRow(instance rdsmodel.InstanceResponse, project string) map[string]any {
	row := shared.NewDeepDetailRow(a.Provider(), a.name, instance.Id, instance.Name, "rds", "RDS::INSTANCE", "database", "database", instance.Region, project)
	row["state"] = strings.ToLower(instance.Status)
	shared.SetDetailTime(row, "created_at", instance.Created, time.RFC3339, time.RFC3339Nano)
	shared.SetDetailTime(row, "updated_at", instance.Updated, time.RFC3339, time.RFC3339Nano)
	attributes := row["attributes"].(map[string]any)
	if instance.Datastore != nil {
		attributes["engine"] = strings.ToLower(instance.Datastore.Type.Value())
		attributes["engine_version"] = instance.Datastore.Version
		if instance.Datastore.CompleteVersion != nil {
			attributes["engine_complete_version"] = *instance.Datastore.CompleteVersion
		}
	}
	attributes["instance_type"] = instance.FlavorRef
	if instance.Cpu != nil {
		attributes["cpu_count"], _ = strconv.Atoi(*instance.Cpu)
	}
	if instance.Mem != nil {
		attributes["memory_gb"], _ = strconv.Atoi(*instance.Mem)
	}
	if instance.Volume != nil {
		attributes["storage_gb"] = instance.Volume.Size
		attributes["storage_type"] = instance.Volume.Type.Value()
	}
	attributes["vpc_id"] = instance.VpcId
	attributes["subnet_id"] = instance.SubnetId
	if instance.ChargeInfo != nil {
		attributes["billing_mode"] = instance.ChargeInfo.ChargeMode.Value()
	}
	shared.SetRelated(row, "security_group_ids", []string{instance.SecurityGroupId})
	related := make([]string, 0, len(instance.RelatedInstance))
	for _, item := range instance.RelatedInstance {
		related = append(related, item.Id)
	}
	shared.SetRelated(row, "replica_ids", related)
	shared.SetPosture(row, "encryption_enabled", instance.DiskEncryptionId != "")
	shared.SetPosture(row, "transport_encryption_enabled", instance.EnableSsl)
	shared.SetPosture(row, "multi_zone", strings.EqualFold(instance.Type, "Ha"))
	shared.SetPosture(row, "publicly_accessible", len(instance.PublicIps) > 0 || (instance.PublicDnsNames != nil && len(*instance.PublicDnsNames) > 0))
	if instance.BackupStrategy != nil {
		shared.SetPosture(row, "backup_enabled", instance.BackupStrategy.KeepDays > 0)
		shared.SetPosture(row, "backup_retention_days", instance.BackupStrategy.KeepDays)
	}
	row["native"].(map[string]any)["instance_type"] = instance.FlavorRef
	return row
}

func (a *huaweiAdapter) huaweiCCEDetailRow(response *ccemodel.ShowClusterResponse, region, project string) map[string]any {
	metadata := response.Metadata
	name := metadata.Name
	if metadata.Alias != nil && *metadata.Alias != "" {
		name = *metadata.Alias
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, *metadata.Uid, name, "cce", "CCE::Cluster", "kubernetes", "cluster", region, project)
	row["tags"] = shared.StringTags(metadata.Labels)
	if metadata.CreationTimestamp != nil {
		shared.SetDetailTime(row, "created_at", *metadata.CreationTimestamp, time.RFC3339, time.RFC3339Nano)
	}
	if metadata.UpdateTimestamp != nil {
		shared.SetDetailTime(row, "updated_at", *metadata.UpdateTimestamp, time.RFC3339, time.RFC3339Nano)
	}
	if response.Status != nil && response.Status.Phase != nil {
		row["state"] = strings.ToLower(*response.Status.Phase)
	}
	if response.Spec == nil {
		return row
	}
	spec := response.Spec
	attributes := row["attributes"].(map[string]any)
	if spec.Version != nil {
		attributes["version"] = *spec.Version
	}
	if spec.PlatformVersion != nil {
		attributes["platform_version"] = *spec.PlatformVersion
	}
	if spec.Category != nil {
		attributes["cluster_type"] = spec.Category.Value()
	}
	if spec.Flavor != nil {
		attributes["instance_type"] = *spec.Flavor
	}
	if spec.HostNetwork != nil {
		attributes["vpc_id"] = spec.HostNetwork.Vpc
		shared.SetRelated(row, "subnet_ids", []string{spec.HostNetwork.Subnet})
		groups := []string{}
		if spec.HostNetwork.SecurityGroup != nil {
			groups = append(groups, *spec.HostNetwork.SecurityGroup)
		}
		if spec.HostNetwork.ControlPlaneSecurityGroup != nil {
			groups = append(groups, *spec.HostNetwork.ControlPlaneSecurityGroup)
			shared.SetRelated(row, "control_plane_security_group_ids", []string{*spec.HostNetwork.ControlPlaneSecurityGroup})
		}
		shared.SetRelated(row, "security_group_ids", groups)
	}
	if spec.ContainerNetwork != nil {
		attributes["network_plugin"] = spec.ContainerNetwork.Mode.Value()
		if spec.ContainerNetwork.Cidr != nil {
			attributes["pod_cidr"] = *spec.ContainerNetwork.Cidr
		}
	}
	if spec.ServiceNetwork != nil && spec.ServiceNetwork.IPv4CIDR != nil {
		attributes["service_cidr"] = *spec.ServiceNetwork.IPv4CIDR
	} else if spec.KubernetesSvcIpRange != nil {
		attributes["service_cidr"] = *spec.KubernetesSvcIpRange
	}
	if response.Status != nil && response.Status.Endpoints != nil {
		public, private, complete := false, false, len(*response.Status.Endpoints) > 0
		for _, endpoint := range *response.Status.Endpoints {
			switch shared.Deref(endpoint.Type) {
			case "External":
				public = true
			case "Internal":
				private = true
			default:
				complete = false
			}
		}
		if complete || public {
			shared.SetPosture(row, "public_endpoint_enabled", public)
		}
		if complete || private {
			shared.SetPosture(row, "private_endpoint_enabled", private)
		}
	}
	if access := spec.PublicAccess; access != nil && access.Cidrs != nil {
		if cidrs, ok := shared.NetworkCIDRs((*access.Cidrs)...); ok && len(cidrs) == len(*access.Cidrs) {
			shared.SetPosture(row, "configured_public_source_cidrs", append([]string{}, cidrs...))
		}
	}
	mode := "Default"
	var keyPresent bool
	if config := spec.EncryptionConfig; config != nil {
		if config.Mode != nil {
			mode = config.Mode.Value()
		} else {
			mode = ""
		}
		keyPresent = shared.Deref(config.KmsKeyID) != ""
	}
	switch mode {
	case "Default", "KMS":
		shared.SetPosture(row, "secrets_encryption_enabled", true)
		shared.SetPosture(row, "secrets_encryption_mode", mode)
		shared.SetPosture(row, "secrets_encryption_key_reference_present", keyPresent)
	}
	shared.SetPostureBool(row, "control_plane_storage_encrypted", spec.EnableMasterVolumeEncryption)
	shared.SetPosture(row, "deletion_protection", spec.DeletionProtection != nil && *spec.DeletionProtection)
	return row
}
