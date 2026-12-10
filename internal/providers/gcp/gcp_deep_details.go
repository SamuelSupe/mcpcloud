package gcp

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type gcpSQLDetailResponse struct {
	Name             string `json:"name"`
	Project          string `json:"project"`
	Region           string `json:"region"`
	DatabaseVersion  string `json:"databaseVersion"`
	State            string `json:"state"`
	GCEZone          string `json:"gceZone"`
	SecondaryGCEZone string `json:"secondaryGceZone"`
	InstanceType     string `json:"instanceType"`
	CreateTime       string `json:"createTime"`
	Settings         struct {
		Tier                      string `json:"tier"`
		AvailabilityType          string `json:"availabilityType"`
		ConnectorEnforcement      string `json:"connectorEnforcement"`
		DeletionProtectionEnabled bool   `json:"deletionProtectionEnabled"`
		StorageAutoResize         bool   `json:"storageAutoResize"`
		DataDiskSizeGB            string `json:"dataDiskSizeGb"`
		BackupConfiguration       struct {
			BackupTier                  string `json:"backupTier"`
			Enabled                     *bool  `json:"enabled"`
			PointInTimeRecoveryEnabled  *bool  `json:"pointInTimeRecoveryEnabled"`
			TransactionLogRetentionDays *int   `json:"transactionLogRetentionDays"`
			BackupRetentionSettings     struct {
				RetainedBackups *int   `json:"retainedBackups"`
				RetentionUnit   string `json:"retentionUnit"`
			} `json:"backupRetentionSettings"`
		} `json:"backupConfiguration"`
		IPConfiguration struct {
			IPv4Enabled        *bool  `json:"ipv4Enabled"`
			PrivateNetwork     string `json:"privateNetwork"`
			RequireSSL         *bool  `json:"requireSsl"`
			SSLMode            string `json:"sslMode"`
			AuthorizedNetworks []struct {
				Value          string `json:"value"`
				ExpirationTime string `json:"expirationTime"`
			} `json:"authorizedNetworks"`
		} `json:"ipConfiguration"`
		DatabaseFlags []struct {
			Name string `json:"name"`
		} `json:"databaseFlags"`
	} `json:"settings"`
	DiskEncryptionConfiguration struct {
		KMSKeyName string `json:"kmsKeyName"`
	} `json:"diskEncryptionConfiguration"`
}

type gcpGKEDetailResponse struct {
	Name                 string            `json:"name"`
	SelfLink             string            `json:"selfLink"`
	Location             string            `json:"location"`
	Zone                 string            `json:"zone"`
	Status               string            `json:"status"`
	CreateTime           string            `json:"createTime"`
	CurrentMasterVersion string            `json:"currentMasterVersion"`
	Network              string            `json:"network"`
	Subnetwork           string            `json:"subnetwork"`
	ClusterIPv4CIDR      string            `json:"clusterIpv4Cidr"`
	ServicesIPv4CIDR     string            `json:"servicesIpv4Cidr"`
	ResourceLabels       map[string]string `json:"resourceLabels"`
	Locations            []string          `json:"locations"`
	NetworkConfig        struct {
		Network    string `json:"network"`
		Subnetwork string `json:"subnetwork"`
	} `json:"networkConfig"`
	PrivateClusterConfig struct {
		EnablePrivateNodes    bool   `json:"enablePrivateNodes"`
		EnablePrivateEndpoint *bool  `json:"enablePrivateEndpoint"`
		PrivateEndpoint       string `json:"privateEndpoint"`
	} `json:"privateClusterConfig"`
	MasterAuthorizedNetworksConfig *gkeAuthorizedNetworks `json:"masterAuthorizedNetworksConfig"`
	ControlPlaneEndpointsConfig    *struct {
		DNS *struct {
			AllowExternalTraffic *bool `json:"allowExternalTraffic"`
		} `json:"dnsEndpointConfig"`
		IP *struct {
			Enabled                  *bool                  `json:"enabled"`
			EnablePublicEndpoint     *bool                  `json:"enablePublicEndpoint"`
			PrivateEndpoint          string                 `json:"privateEndpoint"`
			AuthorizedNetworksConfig *gkeAuthorizedNetworks `json:"authorizedNetworksConfig"`
		} `json:"ipEndpointsConfig"`
	} `json:"controlPlaneEndpointsConfig"`
	LoggingService string `json:"loggingService"`
	LoggingConfig  struct {
		ComponentConfig struct {
			EnableComponents []string `json:"enableComponents"`
		} `json:"componentConfig"`
	} `json:"loggingConfig"`
	DatabaseEncryption struct {
		State   string `json:"state"`
		KeyName string `json:"keyName"`
	} `json:"databaseEncryption"`
	DeletionProtection bool `json:"deletionProtection"`
}

type gkeAuthorizedNetworks struct {
	Enabled    *bool `json:"enabled"`
	CIDRBlocks []struct {
		CIDR string `json:"cidrBlock"`
	} `json:"cidrBlocks"`
}

func (a *gcpAdapter) readDeepDetail(ctx context.Context, request provider.NativeRequest, spec shared.DeepDetailSpec) (provider.Page, error) {
	if spec.Domain == "backend_health" {
		return a.readBackendHealth(ctx, request, spec)
	}
	if spec.Domain == "objects" {
		return a.readObjects(ctx, request, spec)
	}
	if spec.Domain == "live_nodes" || spec.Domain == "live_pods" {
		return a.readLiveNodes(ctx, request, spec)
	}
	if spec.Domain == "node_pool" {
		return a.readNodePools(ctx, request, spec)
	}
	if spec.Domain == "storage" {
		return a.readStorageDetail(ctx, request, spec)
	}
	if spec.Domain == "network" {
		return a.readNetworkDetail(ctx, request, spec)
	}
	if err := shared.ValidateDeepDetailRequest(spec, request); err != nil {
		return provider.Page{}, err
	}
	projectRaw, err := shared.NativeIdentifier(request.Params, "project_id")
	if err != nil {
		return provider.Page{}, shared.DeepParameterError(spec.Operation, err)
	}
	configured := append([]string(nil), a.profile.Scopes.Projects...)
	if scope := a.profile.Options["asset_scope"]; strings.HasPrefix(scope, "projects/") {
		configured = append(configured, shared.ScopeTail(scope))
	}
	project, err := shared.ExactDetailScope(configured, projectRaw, spec.Operation, "project_id")
	if err != nil {
		return provider.Page{}, err
	}
	source, err := shared.PublicIPv4DetailSource(request.Params, spec.Operation)
	if err != nil {
		return provider.Page{}, err
	}
	if source.IsValid() && !shared.DatabasePostureAllowed(a.profile, spec.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: spec.Operation, Message: "profile services must allow database or sqladmin"}
	}
	if spec.Domain == "database" {
		instance, err := shared.NativeIdentifier(request.Params, "instance")
		if err != nil {
			return provider.Page{}, shared.DeepParameterError(spec.Operation, err)
		}
		client, err := a.httpClient(ctx)
		if err != nil {
			return provider.Page{}, shared.AttributeInstanceDetailError(err, spec.Operation)
		}
		var detail gcpSQLDetailResponse
		endpoint := "https://sqladmin.googleapis.com/sql/v1beta4/projects/" + url.PathEscape(project) + "/instances/" + url.PathEscape(instance)
		if err := gcpJSONRequest(ctx, client, http.MethodGet, endpoint, nil, spec.Operation, &detail); err != nil {
			return provider.Page{}, err
		}
		if detail.Name == "" {
			return provider.Page{Requests: 1}, shared.DeepNotFound(spec.Operation, spec.Kind)
		}
		if detail.Name != instance || (detail.Project != "" && detail.Project != project) {
			return provider.Page{Requests: 1}, shared.InvalidDatabaseResponse(spec.Operation, "Cloud SQL returned a different project or instance")
		}
		if detail.Region != "" || source.IsValid() {
			if _, err := shared.VerifyDetailRegion(detail.Region, request.Region, a.profile.Regions, spec.Operation); err != nil {
				return provider.Page{Requests: 1}, err
			}
		}
		row := a.gcpSQLDetailRow(detail, project)
		if source.IsValid() {
			evaluateCloudSQLPublicSource(row, detail, source)
		}
		return shared.OneDeepDetailPage(row), nil
	}
	location, err := shared.NativeIdentifier(request.Params, "location")
	if err != nil || !shared.CloudRegionPattern.MatchString(location) {
		if err == nil {
			err = &provider.Error{Code: "invalid_parameter", Message: "parameter location contains an invalid identifier"}
		}
		return provider.Page{}, shared.DeepParameterError(spec.Operation, err)
	}
	if _, err := shared.VerifyDetailRegion(gcpRegionForLocation(location), request.Region, a.profile.Regions, spec.Operation); err != nil {
		return provider.Page{}, err
	}
	cluster, err := shared.NativeIdentifier(request.Params, "cluster")
	if err != nil {
		return provider.Page{}, shared.DeepParameterError(spec.Operation, err)
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(err, spec.Operation)
	}
	var detail gcpGKEDetailResponse
	endpoint := "https://container.googleapis.com/v1/projects/" + url.PathEscape(project) + "/locations/" + url.PathEscape(location) + "/clusters/" + url.PathEscape(cluster)
	if err := gcpJSONRequest(ctx, client, http.MethodGet, endpoint, nil, spec.Operation, &detail); err != nil {
		return provider.Page{}, err
	}
	if detail.Name == "" {
		return provider.Page{Requests: 1}, shared.DeepNotFound(spec.Operation, spec.Kind)
	}
	if detail.Name != cluster || (detail.Location != "" && detail.Location != location) {
		return provider.Page{Requests: 1}, shared.InvalidDatabaseResponse(spec.Operation, "GKE returned another cluster or location")
	}
	return shared.OneDeepDetailPage(a.gcpGKEDetailRow(detail, project, location)), nil
}

func (a *gcpAdapter) listCloudSQLPosture(ctx context.Context, scope string, req provider.QueryRequest) (provider.Page, error) {
	op := provider.GCPDatabasePostureOperation
	if err := shared.DatabasePostureScope(a.profile, "sqladmin", op, req.Accounts); err != nil {
		return provider.Page{}, err
	}
	project, ok := strings.CutPrefix(scope, "projects/")
	if !ok || project == "" {
		return provider.Page{}, &provider.Error{Code: "invalid_scope", Operation: op, Message: "Cloud SQL posture requires an explicit configured project"}
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(err, op)
	}
	params := url.Values{"maxResults": {strconv.Itoa(max(1, min(req.Limit, 500)))}}
	if req.PageToken != "" {
		params.Set("pageToken", req.PageToken)
	}
	endpoint := "https://sqladmin.googleapis.com/sql/v1beta4/projects/" + url.PathEscape(project) + "/instances?" + params.Encode()
	var response struct {
		Kind          string                  `json:"kind"`
		Items         []gcpSQLDetailResponse  `json:"items"`
		NextPageToken string                  `json:"nextPageToken"`
		Warnings      []struct{ Code string } `json:"warnings"`
	}
	page := provider.Page{Requests: 1}
	if err := gcpJSONRequest(ctx, client, http.MethodGet, endpoint, nil, op, &response); err != nil {
		return page, err
	}
	if (response.Kind != "" && response.Kind != "sql#instancesList") || (response.Kind == "" && response.Items == nil) {
		return page, shared.InvalidDatabaseResponse(op, "Cloud SQL omitted the instance list")
	}
	page.NextToken = response.NextPageToken
	page.Scanned = len(response.Items)
	for _, warning := range response.Warnings {
		if warning.Code == "REGION_UNREACHABLE" {
			page.Incomplete = &provider.Error{Code: "incomplete_provider_response", Operation: op, Retryable: true, Message: "Cloud SQL reported an unreachable region"}
		}
	}
	for _, instance := range response.Items {
		if instance.Name == "" || !shared.CloudRegionPattern.MatchString(instance.Region) || (instance.Project != "" && instance.Project != project) {
			return provider.Page{Requests: 1}, shared.InvalidDatabaseResponse(op, "Cloud SQL returned an invalid instance identity or an instance outside the configured project")
		}
		if !shared.StorageRegionAllowed(instance.Region, a.profile.Regions) {
			continue
		}
		row := a.gcpSQLDetailRow(instance, project)
		backup := instance.Settings.BackupConfiguration
		fields := map[string]any{
			"publicly_accessible":                     shared.DatabaseField(instance.Settings.IPConfiguration.IPv4Enabled),
			"allowed_source_cidrs":                    gcpSQLAuthorizedCIDRs(instance),
			"transport_encryption_required":           gcpSQLTransportRequired(instance),
			"encryption_enabled":                      true, // Cloud SQL encrypts customer data at rest with either key type.
			"customer_managed_encryption_key_enabled": instance.DiskEncryptionConfiguration.KMSKeyName != "",
			"backup_tier":                             nil,
			"backup_enabled":                          shared.DatabaseField(backup.Enabled),
			"backup_retention_count":                  nil,
			"pitr_log_retention_days":                 shared.DatabaseField(backup.TransactionLogRetentionDays),
			"point_in_time_recovery_enabled":          shared.DatabaseField(backup.PointInTimeRecoveryEnabled),
		}
		switch backup.BackupRetentionSettings.RetentionUnit {
		case "", "RETENTION_UNIT_UNSPECIFIED", "COUNT":
			fields["backup_retention_count"] = shared.DatabaseField(backup.BackupRetentionSettings.RetainedBackups)
		}
		switch backup.BackupTier {
		case "STANDARD":
			fields["backup_tier"] = "standard"
		case "ADVANCED", "ENHANCED":
			fields["backup_tier"] = "enhanced"
			// The instance settings do not establish the backup plan managed by Backup and DR.
			delete(fields, "backup_enabled")
			delete(fields, "backup_retention_count")
		}
		shared.ApplyDatabasePosture(row, fields)
		page.Rows = append(page.Rows, row)
	}
	return page, nil
}

func gcpSQLAuthorizedCIDRs(instance gcpSQLDetailResponse) any {
	networks := instance.Settings.IPConfiguration.AuthorizedNetworks
	if networks == nil {
		return nil
	}
	cidrs := make([]string, 0, len(networks))
	now := time.Now()
	for _, network := range networks {
		if network.ExpirationTime != "" {
			expires, err := time.Parse(time.RFC3339, network.ExpirationTime)
			if err != nil {
				return nil
			}
			if !expires.After(now) {
				continue
			}
		}
		prefix, err := netip.ParsePrefix(network.Value)
		if err != nil {
			addr, ipErr := netip.ParseAddr(network.Value)
			if ipErr != nil || !addr.Is4() {
				return nil
			}
			prefix = netip.PrefixFrom(addr, 32)
		}
		cidrs = append(cidrs, prefix.Masked().String())
	}
	return cidrs
}

func evaluateCloudSQLPublicSource(row map[string]any, detail gcpSQLDetailResponse, source netip.Addr) {
	decision := "unknown"
	ip := detail.Settings.IPConfiguration.IPv4Enabled
	connectors := detail.Settings.ConnectorEnforcement
	switch {
	case ip != nil && !*ip || connectors == "REQUIRED":
		decision = "denied"
	case ip != nil && *ip:
		if cidrs, ok := gcpSQLAuthorizedCIDRs(detail).([]string); ok {
			decision = "denied"
			for _, cidr := range cidrs {
				prefix, _ := netip.ParsePrefix(cidr)
				if prefix.Contains(source) {
					decision = "unknown"
					if connectors == "NOT_REQUIRED" {
						decision = "allowed"
					}
					break
				}
			}
		}
	}
	shared.SetDatabasePublicSourceDecision(row, decision, gcpSQLTransportRequired(detail))
}

func gcpSQLTransportRequired(detail gcpSQLDetailResponse) any {
	ipConfig := detail.Settings.IPConfiguration
	switch ipConfig.SSLMode {
	case "ALLOW_UNENCRYPTED_AND_ENCRYPTED":
		return false
	case "ENCRYPTED_ONLY", "TRUSTED_CLIENT_CERTIFICATE_REQUIRED":
		return true
	case "", "SSL_MODE_UNSPECIFIED":
		return shared.DatabaseField(ipConfig.RequireSSL)
	default:
		return nil
	}
}

func (a *gcpAdapter) gcpSQLDetailRow(detail gcpSQLDetailResponse, project string) map[string]any {
	row := shared.NewDeepDetailRow(a.Provider(), a.name, detail.Name, detail.Name, "sqladmin", "sqladmin.googleapis.com/Instance", "database", "database", detail.Region, project)
	row["state"] = strings.ToLower(detail.State)
	row["zone"] = detail.GCEZone
	shared.SetDetailTime(row, "created_at", detail.CreateTime, time.RFC3339, time.RFC3339Nano)
	attributes := row["attributes"].(map[string]any)
	attributes["engine"] = strings.ToLower(strings.Split(detail.DatabaseVersion, "_")[0])
	attributes["engine_version"] = detail.DatabaseVersion
	attributes["instance_type"] = detail.Settings.Tier
	attributes["storage_gb"] = detail.Settings.DataDiskSizeGB
	attributes["vpc_id"] = shared.LastName(detail.Settings.IPConfiguration.PrivateNetwork)
	shared.SetPosture(row, "customer_managed_encryption_key_enabled", detail.DiskEncryptionConfiguration.KMSKeyName != "")
	shared.SetPosture(row, "backup_enabled", shared.ValueOrZero(detail.Settings.BackupConfiguration.Enabled))
	if days := detail.Settings.BackupConfiguration.TransactionLogRetentionDays; days != nil {
		shared.SetPosture(row, "pitr_log_retention_days", *days)
	}
	if count := detail.Settings.BackupConfiguration.BackupRetentionSettings.RetainedBackups; count != nil {
		shared.SetPosture(row, "retained_backups", *count)
		shared.SetPosture(row, "backup_retention_count", *count)
	}
	shared.SetPosture(row, "point_in_time_recovery_enabled", shared.ValueOrZero(detail.Settings.BackupConfiguration.PointInTimeRecoveryEnabled))
	shared.SetPosture(row, "multi_zone", detail.Settings.AvailabilityType == "REGIONAL" || detail.SecondaryGCEZone != "")
	shared.SetPostureBool(row, "publicly_accessible", detail.Settings.IPConfiguration.IPv4Enabled)
	shared.SetPosture(row, "private_endpoint_enabled", detail.Settings.IPConfiguration.PrivateNetwork != "")
	if required := gcpSQLTransportRequired(detail); required != nil {
		shared.SetPosture(row, "transport_encryption_required", required)
	}
	shared.SetPosture(row, "deletion_protection", detail.Settings.DeletionProtectionEnabled)
	shared.SetPosture(row, "storage_auto_resize", detail.Settings.StorageAutoResize)
	flags := make([]string, 0, len(detail.Settings.DatabaseFlags))
	for _, flag := range detail.Settings.DatabaseFlags {
		flags = append(flags, flag.Name)
	}
	shared.SetRelated(row, "database_flag_names", flags)
	row["native"].(map[string]any)["instance_type"] = detail.Settings.Tier
	return row
}

func (a *gcpAdapter) gcpGKEDetailRow(detail gcpGKEDetailResponse, project, location string) map[string]any {
	id := detail.SelfLink
	if id == "" {
		id = "projects/" + project + "/locations/" + location + "/clusters/" + detail.Name
	}
	region := gcpRegionForLocation(location)
	zone := detail.Zone
	if zone != "" {
		region = gcpRegionForLocation(zone)
	}
	row := shared.NewDeepDetailRow(a.Provider(), a.name, id, detail.Name, "container", "container.googleapis.com/Cluster", "kubernetes", "cluster", region, project)
	row["zone"] = zone
	row["state"] = strings.ToLower(detail.Status)
	shared.SetDetailTime(row, "created_at", detail.CreateTime, time.RFC3339, time.RFC3339Nano)
	attributes := row["attributes"].(map[string]any)
	attributes["version"] = detail.CurrentMasterVersion
	attributes["network_plugin"] = "gke"
	attributes["service_cidr"] = detail.ServicesIPv4CIDR
	attributes["pod_cidr"] = detail.ClusterIPv4CIDR
	network, subnet := detail.NetworkConfig.Network, detail.NetworkConfig.Subnetwork
	if network == "" {
		network = detail.Network
	}
	if subnet == "" {
		subnet = detail.Subnetwork
	}
	attributes["vpc_id"] = shared.LastName(network)
	shared.SetRelated(row, "subnet_ids", []string{shared.LastName(subnet)})
	shared.SetRelated(row, "locations", detail.Locations)
	setGKEEndpoints(row, detail)
	// GKE always records Admin Activity. Data Access categories depend on IAM audit policy.
	shared.SetPosture(row, "admin_activity_audit_enabled", true)
	if configured := detail.LoggingConfig.ComponentConfig.EnableComponents; configured != nil {
		components := []string{}
		for _, component := range configured {
			if shared.StringIn([]string{"APISERVER", "SCHEDULER", "CONTROLLER_MANAGER", "KCP_SSHD", "KCP_CONNECTION", "KCP_HPA", "KCP_VPA"}, component) {
				components = append(components, component)
			}
		}
		shared.SetPosture(row, "control_plane_log_components", components)
		shared.SetPosture(row, "control_plane_logging_enabled", len(components) != 0)
	}
	switch detail.DatabaseEncryption.State {
	case "ENCRYPTED", "DECRYPTED":
		shared.SetPosture(row, "secrets_encryption_enabled", detail.DatabaseEncryption.State == "ENCRYPTED")
	}
	shared.SetPosture(row, "control_plane_storage_encrypted", true)
	shared.SetPosture(row, "control_plane_storage_key_manager", "platform")
	if key := detail.DatabaseEncryption.KeyName; detail.DatabaseEncryption.State == "ENCRYPTED" && strings.HasPrefix(key, "projects/") && strings.Contains(key, "/cryptoKeys/") {
		shared.SetPosture(row, "configured_secrets_encryption_key_manager", "customer")
	}
	shared.SetPosture(row, "deletion_protection", detail.DeletionProtection)
	for key, value := range detail.ResourceLabels {
		row["tags"].(map[string]any)[key] = value
	}
	return row
}

func setGKEEndpoints(row map[string]any, detail gcpGKEDetailResponse) {
	networks := detail.MasterAuthorizedNetworksConfig
	endpoints := detail.ControlPlaneEndpointsConfig
	if endpoints != nil && endpoints.DNS != nil {
		shared.SetPostureBool(row, "dns_external_traffic_allowed", endpoints.DNS.AllowExternalTraffic)
	}
	if endpoints != nil && endpoints.IP != nil {
		ip := endpoints.IP
		if ip.Enabled != nil && !*ip.Enabled {
			shared.SetPosture(row, "private_endpoint_enabled", false)
			shared.SetPosture(row, "public_endpoint_enabled", false)
		} else {
			shared.SetPostureBool(row, "public_endpoint_enabled", ip.EnablePublicEndpoint)
			if ip.PrivateEndpoint != "" {
				shared.SetPosture(row, "private_endpoint_enabled", true)
			}
		}
		if ip.AuthorizedNetworksConfig != nil {
			networks = ip.AuthorizedNetworksConfig
		}
	} else {
		legacy := detail.PrivateClusterConfig
		if legacy.EnablePrivateEndpoint != nil {
			shared.SetPosture(row, "public_endpoint_enabled", !*legacy.EnablePrivateEndpoint)
		}
		if legacy.PrivateEndpoint != "" || shared.ValueOrZero(legacy.EnablePrivateEndpoint) {
			shared.SetPosture(row, "private_endpoint_enabled", true)
		}
	}
	if networks != nil {
		shared.SetPostureBool(row, "authorized_networks_enabled", networks.Enabled)
		if networks.CIDRBlocks != nil {
			cidrs := make([]string, 0, len(networks.CIDRBlocks))
			for _, block := range networks.CIDRBlocks {
				prefix, err := netip.ParsePrefix(block.CIDR)
				if err != nil {
					return
				}
				cidrs = append(cidrs, prefix.Masked().String())
			}
			shared.SetPosture(row, "authorized_source_cidrs", cidrs)
		}
	}
}
