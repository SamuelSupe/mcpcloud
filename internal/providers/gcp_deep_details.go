package providers

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"mcpcloud/internal/provider"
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

func (a *gcpAdapter) readDeepDetail(ctx context.Context, request provider.NativeRequest, spec deepDetailSpec) (provider.Page, error) {
	if spec.domain == "backend_health" {
		return a.readBackendHealth(ctx, request, spec)
	}
	if spec.domain == "objects" {
		return a.readObjects(ctx, request, spec)
	}
	if spec.domain == "live_nodes" || spec.domain == "live_pods" {
		return a.readLiveNodes(ctx, request, spec)
	}
	if spec.domain == "node_pool" {
		return a.readNodePools(ctx, request, spec)
	}
	if spec.domain == "storage" {
		return a.readStorageDetail(ctx, request, spec)
	}
	if spec.domain == "network" {
		return a.readNetworkDetail(ctx, request, spec)
	}
	if err := validateDeepDetailRequest(spec, request); err != nil {
		return provider.Page{}, err
	}
	projectRaw, err := nativeIdentifier(request.Params, "project_id")
	if err != nil {
		return provider.Page{}, deepParameterError(spec.operation, err)
	}
	configured := append([]string(nil), a.profile.Scopes.Projects...)
	if scope := a.profile.Options["asset_scope"]; strings.HasPrefix(scope, "projects/") {
		configured = append(configured, scopeTail(scope))
	}
	project, err := exactDetailScope(configured, projectRaw, spec.operation, "project_id")
	if err != nil {
		return provider.Page{}, err
	}
	source, err := publicIPv4DetailSource(request.Params, spec.operation)
	if err != nil {
		return provider.Page{}, err
	}
	if source.IsValid() && !databasePostureAllowed(a.profile, spec.service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: spec.operation, Message: "profile services must allow database or sqladmin"}
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, attributeInstanceDetailError(err, spec.operation)
	}
	if spec.domain == "database" {
		instance, err := nativeIdentifier(request.Params, "instance")
		if err != nil {
			return provider.Page{}, deepParameterError(spec.operation, err)
		}
		var detail gcpSQLDetailResponse
		endpoint := "https://sqladmin.googleapis.com/sql/v1beta4/projects/" + url.PathEscape(project) + "/instances/" + url.PathEscape(instance)
		if err := gcpJSONRequest(ctx, client, http.MethodGet, endpoint, nil, spec.operation, &detail); err != nil {
			return provider.Page{}, err
		}
		if detail.Name == "" {
			return provider.Page{Requests: 1}, deepNotFound(spec.operation, spec.kind)
		}
		if detail.Name != instance || (detail.Project != "" && detail.Project != project) {
			return provider.Page{Requests: 1}, invalidDatabaseResponse(spec.operation, "Cloud SQL returned a different project or instance")
		}
		row := a.gcpSQLDetailRow(detail, project)
		if source.IsValid() {
			if !cloudRegionPattern.MatchString(detail.Region) || !storageRegionAllowed(detail.Region, a.profile.Regions) ||
				(request.Region != "" && request.Region != "*" && request.Region != detail.Region) {
				return provider.Page{Requests: 1}, &provider.Error{Code: "scope_not_allowed", Operation: spec.operation, Message: "Cloud SQL returned an instance outside the selected region"}
			}
			evaluateCloudSQLPublicSource(row, detail, source)
		}
		return oneDeepDetailPage(row), nil
	}
	location, err := nativeIdentifier(request.Params, "location")
	if err != nil || !cloudRegionPattern.MatchString(location) {
		if err == nil {
			err = &provider.Error{Code: "invalid_parameter", Message: "parameter location contains an invalid identifier"}
		}
		return provider.Page{}, deepParameterError(spec.operation, err)
	}
	cluster, err := nativeIdentifier(request.Params, "cluster")
	if err != nil {
		return provider.Page{}, deepParameterError(spec.operation, err)
	}
	var detail gcpGKEDetailResponse
	endpoint := "https://container.googleapis.com/v1/projects/" + url.PathEscape(project) + "/locations/" + url.PathEscape(location) + "/clusters/" + url.PathEscape(cluster)
	if err := gcpJSONRequest(ctx, client, http.MethodGet, endpoint, nil, spec.operation, &detail); err != nil {
		return provider.Page{}, err
	}
	if detail.Name == "" {
		return provider.Page{Requests: 1}, deepNotFound(spec.operation, spec.kind)
	}
	if detail.Name != cluster || (detail.Location != "" && detail.Location != location) {
		return provider.Page{Requests: 1}, invalidDatabaseResponse(spec.operation, "GKE returned another cluster or location")
	}
	return oneDeepDetailPage(a.gcpGKEDetailRow(detail, project, location)), nil
}

func (a *gcpAdapter) listCloudSQLPosture(ctx context.Context, scope string, req provider.QueryRequest) (provider.Page, error) {
	op := provider.GCPDatabasePostureOperation
	if err := databasePostureScope(a.profile, "sqladmin", op, req.Accounts); err != nil {
		return provider.Page{}, err
	}
	project, ok := strings.CutPrefix(scope, "projects/")
	if !ok || project == "" {
		return provider.Page{}, &provider.Error{Code: "invalid_scope", Operation: op, Message: "Cloud SQL posture requires an explicit configured project"}
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, attributeInstanceDetailError(err, op)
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
		return page, invalidDatabaseResponse(op, "Cloud SQL omitted the instance list")
	}
	page.NextToken = response.NextPageToken
	page.Scanned = len(response.Items)
	for _, warning := range response.Warnings {
		if warning.Code == "REGION_UNREACHABLE" {
			page.Incomplete = &provider.Error{Code: "incomplete_provider_response", Operation: op, Retryable: true, Message: "Cloud SQL reported an unreachable region"}
		}
	}
	for _, instance := range response.Items {
		if instance.Name == "" || !cloudRegionPattern.MatchString(instance.Region) || (instance.Project != "" && instance.Project != project) {
			return provider.Page{Requests: 1}, invalidDatabaseResponse(op, "Cloud SQL returned an invalid instance identity or an instance outside the configured project")
		}
		if !storageRegionAllowed(instance.Region, a.profile.Regions) {
			continue
		}
		row := a.gcpSQLDetailRow(instance, project)
		backup := instance.Settings.BackupConfiguration
		fields := map[string]any{
			"publicly_accessible":                     databaseField(instance.Settings.IPConfiguration.IPv4Enabled),
			"allowed_source_cidrs":                    gcpSQLAuthorizedCIDRs(instance),
			"transport_encryption_required":           gcpSQLTransportRequired(instance),
			"encryption_enabled":                      true, // Cloud SQL encrypts customer data at rest with either key type.
			"customer_managed_encryption_key_enabled": instance.DiskEncryptionConfiguration.KMSKeyName != "",
			"backup_tier":                             nil,
			"backup_enabled":                          databaseField(backup.Enabled),
			"backup_retention_count":                  nil,
			"pitr_log_retention_days":                 databaseField(backup.TransactionLogRetentionDays),
			"point_in_time_recovery_enabled":          databaseField(backup.PointInTimeRecoveryEnabled),
		}
		switch backup.BackupRetentionSettings.RetentionUnit {
		case "", "RETENTION_UNIT_UNSPECIFIED", "COUNT":
			fields["backup_retention_count"] = databaseField(backup.BackupRetentionSettings.RetainedBackups)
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
		applyDatabasePosture(row, fields)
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
	setDatabasePublicSourceDecision(row, decision, gcpSQLTransportRequired(detail))
}

func gcpSQLTransportRequired(detail gcpSQLDetailResponse) any {
	ipConfig := detail.Settings.IPConfiguration
	switch ipConfig.SSLMode {
	case "ALLOW_UNENCRYPTED_AND_ENCRYPTED":
		return false
	case "ENCRYPTED_ONLY", "TRUSTED_CLIENT_CERTIFICATE_REQUIRED":
		return true
	case "", "SSL_MODE_UNSPECIFIED":
		return databaseField(ipConfig.RequireSSL)
	default:
		return nil
	}
}

func (a *gcpAdapter) gcpSQLDetailRow(detail gcpSQLDetailResponse, project string) map[string]any {
	row := newDeepDetailRow(a.Provider(), a.name, detail.Name, detail.Name, "sqladmin", "sqladmin.googleapis.com/Instance", "database", "database", detail.Region, project)
	row["state"] = strings.ToLower(detail.State)
	row["zone"] = detail.GCEZone
	setDetailTime(row, "created_at", detail.CreateTime, time.RFC3339, time.RFC3339Nano)
	attributes := row["attributes"].(map[string]any)
	attributes["engine"] = strings.ToLower(strings.Split(detail.DatabaseVersion, "_")[0])
	attributes["engine_version"] = detail.DatabaseVersion
	attributes["instance_type"] = detail.Settings.Tier
	attributes["storage_gb"] = detail.Settings.DataDiskSizeGB
	attributes["vpc_id"] = lastName(detail.Settings.IPConfiguration.PrivateNetwork)
	setPosture(row, "customer_managed_encryption_key_enabled", detail.DiskEncryptionConfiguration.KMSKeyName != "")
	setPosture(row, "backup_enabled", valueOrZero(detail.Settings.BackupConfiguration.Enabled))
	if days := detail.Settings.BackupConfiguration.TransactionLogRetentionDays; days != nil {
		setPosture(row, "pitr_log_retention_days", *days)
	}
	if count := detail.Settings.BackupConfiguration.BackupRetentionSettings.RetainedBackups; count != nil {
		setPosture(row, "retained_backups", *count)
		setPosture(row, "backup_retention_count", *count)
	}
	setPosture(row, "point_in_time_recovery_enabled", valueOrZero(detail.Settings.BackupConfiguration.PointInTimeRecoveryEnabled))
	setPosture(row, "multi_zone", detail.Settings.AvailabilityType == "REGIONAL" || detail.SecondaryGCEZone != "")
	setPostureBool(row, "publicly_accessible", detail.Settings.IPConfiguration.IPv4Enabled)
	setPosture(row, "private_endpoint_enabled", detail.Settings.IPConfiguration.PrivateNetwork != "")
	if required := gcpSQLTransportRequired(detail); required != nil {
		setPosture(row, "transport_encryption_required", required)
	}
	setPosture(row, "deletion_protection", detail.Settings.DeletionProtectionEnabled)
	setPosture(row, "storage_auto_resize", detail.Settings.StorageAutoResize)
	flags := make([]string, 0, len(detail.Settings.DatabaseFlags))
	for _, flag := range detail.Settings.DatabaseFlags {
		flags = append(flags, flag.Name)
	}
	setRelated(row, "database_flag_names", flags)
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
	row := newDeepDetailRow(a.Provider(), a.name, id, detail.Name, "container", "container.googleapis.com/Cluster", "kubernetes", "cluster", region, project)
	row["zone"] = zone
	row["state"] = strings.ToLower(detail.Status)
	setDetailTime(row, "created_at", detail.CreateTime, time.RFC3339, time.RFC3339Nano)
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
	attributes["vpc_id"] = lastName(network)
	setRelated(row, "subnet_ids", []string{lastName(subnet)})
	setRelated(row, "locations", detail.Locations)
	setGKEEndpoints(row, detail)
	// GKE always records Admin Activity. Data Access categories depend on IAM audit policy.
	setPosture(row, "admin_activity_audit_enabled", true)
	if configured := detail.LoggingConfig.ComponentConfig.EnableComponents; configured != nil {
		components := []string{}
		for _, component := range configured {
			if stringIn([]string{"APISERVER", "SCHEDULER", "CONTROLLER_MANAGER", "KCP_SSHD", "KCP_CONNECTION", "KCP_HPA", "KCP_VPA"}, component) {
				components = append(components, component)
			}
		}
		setPosture(row, "control_plane_log_components", components)
		setPosture(row, "control_plane_logging_enabled", len(components) != 0)
	}
	switch detail.DatabaseEncryption.State {
	case "ENCRYPTED", "DECRYPTED":
		setPosture(row, "secrets_encryption_enabled", detail.DatabaseEncryption.State == "ENCRYPTED")
	}
	setPosture(row, "control_plane_storage_encrypted", true)
	setPosture(row, "control_plane_storage_key_manager", "platform")
	if key := detail.DatabaseEncryption.KeyName; detail.DatabaseEncryption.State == "ENCRYPTED" && strings.HasPrefix(key, "projects/") && strings.Contains(key, "/cryptoKeys/") {
		setPosture(row, "configured_secrets_encryption_key_manager", "customer")
	}
	setPosture(row, "deletion_protection", detail.DeletionProtection)
	for key, value := range detail.ResourceLabels {
		row["tags"].(map[string]any)[key] = value
	}
	return row
}

func setGKEEndpoints(row map[string]any, detail gcpGKEDetailResponse) {
	networks := detail.MasterAuthorizedNetworksConfig
	endpoints := detail.ControlPlaneEndpointsConfig
	if endpoints != nil && endpoints.DNS != nil {
		setPostureBool(row, "dns_external_traffic_allowed", endpoints.DNS.AllowExternalTraffic)
	}
	if endpoints != nil && endpoints.IP != nil {
		ip := endpoints.IP
		if ip.Enabled != nil && !*ip.Enabled {
			setPosture(row, "private_endpoint_enabled", false)
			setPosture(row, "public_endpoint_enabled", false)
		} else {
			setPostureBool(row, "public_endpoint_enabled", ip.EnablePublicEndpoint)
			if ip.PrivateEndpoint != "" {
				setPosture(row, "private_endpoint_enabled", true)
			}
		}
		if ip.AuthorizedNetworksConfig != nil {
			networks = ip.AuthorizedNetworksConfig
		}
	} else {
		legacy := detail.PrivateClusterConfig
		if legacy.EnablePrivateEndpoint != nil {
			setPosture(row, "public_endpoint_enabled", !*legacy.EnablePrivateEndpoint)
		}
		if legacy.PrivateEndpoint != "" || valueOrZero(legacy.EnablePrivateEndpoint) {
			setPosture(row, "private_endpoint_enabled", true)
		}
	}
	if networks != nil {
		setPostureBool(row, "authorized_networks_enabled", networks.Enabled)
		if networks.CIDRBlocks != nil {
			cidrs := make([]string, 0, len(networks.CIDRBlocks))
			for _, block := range networks.CIDRBlocks {
				prefix, err := netip.ParsePrefix(block.CIDR)
				if err != nil {
					return
				}
				cidrs = append(cidrs, prefix.Masked().String())
			}
			setPosture(row, "authorized_source_cidrs", cidrs)
		}
	}
}
