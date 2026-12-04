package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"mcpcloud/internal/provider"
)

type azurePostgreSQLDetailResponse struct {
	ID       string            `json:"id"`
	Name     string            `json:"name"`
	Type     string            `json:"type"`
	Location string            `json:"location"`
	Tags     map[string]string `json:"tags"`
	SKU      struct {
		Name string `json:"name"`
		Tier string `json:"tier"`
	} `json:"sku"`
	Properties struct {
		Version          string `json:"version"`
		State            string `json:"state"`
		AvailabilityZone string `json:"availabilityZone"`
		CreateTime       string `json:"createTime"`
		AuthConfig       struct {
			ActiveDirectoryAuth, PasswordAuth string
		} `json:"authConfig"`
		Storage struct {
			StorageSizeGB int    `json:"storageSizeGB"`
			AutoGrow      string `json:"autoGrow"`
		} `json:"storage"`
		Backup struct {
			BackupRetentionDays *int   `json:"backupRetentionDays"`
			GeoRedundantBackup  string `json:"geoRedundantBackup"`
		} `json:"backup"`
		HighAvailability struct {
			Mode                    string `json:"mode"`
			State                   string `json:"state"`
			StandbyAvailabilityZone string `json:"standbyAvailabilityZone"`
		} `json:"highAvailability"`
		DataEncryption struct {
			Type string `json:"type"`
		} `json:"dataEncryption"`
		Network struct {
			PublicNetworkAccess       string `json:"publicNetworkAccess"`
			DelegatedSubnetResourceID string `json:"delegatedSubnetResourceId"`
			PrivateDNSEntryResourceID string `json:"privateDnsZoneArmResourceId"`
		} `json:"network"`
		ReplicationRole string `json:"replicationRole"`
	} `json:"properties"`
	SystemData struct {
		CreatedAt      string `json:"createdAt"`
		LastModifiedAt string `json:"lastModifiedAt"`
	} `json:"systemData"`
}

type azureAKSDetailResponse struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	Type       string            `json:"type"`
	Location   string            `json:"location"`
	Tags       map[string]string `json:"tags"`
	Properties struct {
		ProvisioningState        string `json:"provisioningState"`
		KubernetesVersion        string `json:"kubernetesVersion"`
		CurrentKubernetesVersion string `json:"currentKubernetesVersion"`
		EnableRBAC               *bool  `json:"enableRBAC"`
		DisableLocalAccounts     *bool  `json:"disableLocalAccounts"`
		SupportPlan              string `json:"supportPlan"`
		NetworkProfile           struct {
			NetworkPlugin string `json:"networkPlugin"`
			NetworkPolicy string `json:"networkPolicy"`
			PodCIDR       string `json:"podCidr"`
			ServiceCIDR   string `json:"serviceCidr"`
		} `json:"networkProfile"`
		APIServerAccessProfile struct {
			EnablePrivateCluster           *bool    `json:"enablePrivateCluster"`
			EnablePrivateClusterPublicFQDN *bool    `json:"enablePrivateClusterPublicFQDN"`
			DisableRunCommand              bool     `json:"disableRunCommand"`
			AuthorizedIPRanges             []string `json:"authorizedIPRanges"`
		} `json:"apiServerAccessProfile"`
		SecurityProfile struct {
			AzureKeyVaultKMS *struct {
				Enabled *bool  `json:"enabled"`
				KeyID   string `json:"keyId"`
			} `json:"azureKeyVaultKms"`
			Defender struct {
				SecurityMonitoring struct {
					Enabled *bool `json:"enabled"`
				} `json:"securityMonitoring"`
			} `json:"defender"`
		} `json:"securityProfile"`
		AddonProfiles map[string]struct {
			Enabled bool `json:"enabled"`
		} `json:"addonProfiles"`
		AgentPoolProfiles []struct {
			Name              string   `json:"name"`
			VnetSubnetID      string   `json:"vnetSubnetID"`
			AvailabilityZones []string `json:"availabilityZones"`
		} `json:"agentPoolProfiles"`
	} `json:"properties"`
	SystemData struct {
		CreatedAt      string `json:"createdAt"`
		LastModifiedAt string `json:"lastModifiedAt"`
	} `json:"systemData"`
}

func (a *azureAdapter) readDeepDetail(ctx context.Context, request provider.NativeRequest, spec deepDetailSpec) (provider.Page, error) {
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
	subscriptionRaw, err := nativeIdentifier(request.Params, "subscription_id")
	if err != nil {
		return provider.Page{}, deepParameterError(spec.operation, err)
	}
	subscription, err := exactDetailScope(a.profile.Scopes.Subscriptions, subscriptionRaw, spec.operation, "subscription_id")
	if err != nil {
		return provider.Page{}, err
	}
	resourceGroup, err := nativeLiteral(request.Params, "resource_group")
	if err != nil {
		return provider.Page{}, deepParameterError(spec.operation, err)
	}
	name, err := nativeLiteral(request.Params, "name")
	if err != nil {
		return provider.Page{}, deepParameterError(spec.operation, err)
	}
	source, err := publicIPv4DetailSource(request.Params, spec.operation)
	if err != nil {
		return provider.Page{}, err
	}
	if source.IsValid() && (!databasePostureAllowed(a.profile, spec.service) || !validAzureStorageSegment(resourceGroup) || !validAzureStorageSegment(name)) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: spec.operation, Message: "public source assessment requires one allowed PostgreSQL server"}
	}
	token, err := a.accessToken(ctx, spec.operation)
	if err != nil {
		return provider.Page{}, attributeInstanceDetailError(err, spec.operation)
	}
	base := "https://management.azure.com/subscriptions/" + url.PathEscape(subscription) + "/resourceGroups/" + url.PathEscape(resourceGroup) + "/providers/"
	if spec.domain == "database" {
		var detail azurePostgreSQLDetailResponse
		endpoint := base + "Microsoft.DBforPostgreSQL/flexibleServers/" + url.PathEscape(name) + "?api-version=2025-08-01"
		if err := azureDetailGET(ctx, endpoint, token, spec.operation, &detail); err != nil {
			return provider.Page{}, err
		}
		if detail.ID == "" {
			return provider.Page{Requests: 1}, deepNotFound(spec.operation, spec.kind)
		}
		want := "/subscriptions/" + subscription + "/resourceGroups/" + resourceGroup + "/providers/Microsoft.DBforPostgreSQL/flexibleServers/" + name
		if !strings.EqualFold(detail.ID, want) {
			return provider.Page{Requests: 1}, invalidDatabaseResponse(spec.operation, "Azure returned a different PostgreSQL server")
		}
		row := a.azurePostgreSQLDetailRow(detail, subscription, resourceGroup)
		if !source.IsValid() {
			return oneDeepDetailPage(row), nil
		}
		if _, err := verifyAzureResourceRegion(detail.Location, request.Region, a.profile.Regions, spec.operation); err != nil {
			return provider.Page{Requests: 1}, err
		}
		return a.readPostgreSQLPublicSource(ctx, request, row, detail.Properties.Network.PublicNetworkAccess, source), nil
	}
	var detail azureAKSDetailResponse
	endpoint := base + "Microsoft.ContainerService/managedClusters/" + url.PathEscape(name) + "?api-version=2025-10-01"
	if err := azureDetailGET(ctx, endpoint, token, spec.operation, &detail); err != nil {
		return provider.Page{}, err
	}
	if detail.ID == "" {
		return provider.Page{Requests: 1}, deepNotFound(spec.operation, spec.kind)
	}
	want := "/subscriptions/" + subscription + "/resourceGroups/" + resourceGroup + "/providers/Microsoft.ContainerService/managedClusters/" + name
	if !strings.EqualFold(detail.ID, want) {
		return provider.Page{Requests: 1}, invalidDatabaseResponse(spec.operation, "Azure returned a different AKS cluster")
	}
	if _, err := verifyAzureResourceRegion(detail.Location, request.Region, a.profile.Regions, spec.operation); err != nil {
		return provider.Page{Requests: 1}, err
	}
	page := oneDeepDetailPage(a.azureAKSDetailRow(detail, subscription, resourceGroup))
	auditBatchEvidence(page.Rows[0])
	e := newControlPlaneEvidence(ctx, request, detail.ID, &page)
	if err := a.collectAKSAudit(e); err != nil {
		e.fail("audit_enabled", err)
	}
	return page, nil
}

func azureDetailGET(ctx context.Context, endpoint, token, operation string, target any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return &provider.Error{Code: "invalid_request", Operation: operation, Message: err.Error()}
	}
	request.Header.Set("Authorization", "Bearer "+token)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return &provider.Error{Code: "azure_api_error", Operation: operation, Message: err.Error(), Retryable: true}
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		if response.StatusCode == http.StatusForbidden {
			return &provider.Error{Code: "permission_denied", Operation: operation, Message: "Azure denied the resource read"}
		}
		body, _ := io.ReadAll(io.LimitReader(response.Body, 1024))
		code := "azure_api_error"
		if response.StatusCode == http.StatusNotFound {
			code = "not_found"
		}
		return &provider.Error{Code: code, Operation: operation, Message: fmt.Sprintf("HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(body))), Retryable: response.StatusCode == 429 || response.StatusCode >= 500}
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(target); err != nil {
		return &provider.Error{Code: "invalid_provider_response", Operation: operation, Message: err.Error()}
	}
	return nil
}

func (a *azureAdapter) listPostgreSQLPosture(ctx context.Context, req provider.QueryRequest) (provider.Page, error) {
	op := provider.AzureDatabasePostureOperation
	if err := databasePostureScope(a.profile, "dbforpostgresql", op, req.Accounts); err != nil {
		return provider.Page{}, err
	}
	subscription, err := exactDetailScope(a.profile.Scopes.Subscriptions, req.Accounts[0], op, "subscription_id")
	if err != nil {
		return provider.Page{}, err
	}
	const version = "2024-08-01"
	path := "/subscriptions/" + url.PathEscape(subscription) + "/providers/Microsoft.DBforPostgreSQL/flexibleServers"
	endpoint := "https://management.azure.com" + path + "?api-version=" + version
	if req.PageToken != "" {
		if !validAzureARMContinuation(req.PageToken, path, version) {
			return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op, Message: "cursor does not match this Azure PostgreSQL subscription"}
		}
		endpoint = req.PageToken
	}
	token, err := a.accessToken(ctx, op)
	if err != nil {
		return provider.Page{}, attributeInstanceDetailError(err, op)
	}
	var response struct {
		Value    *[]azurePostgreSQLDetailResponse `json:"value"`
		NextLink string                           `json:"nextLink"`
	}
	page := provider.Page{Requests: 1}
	if err := azureDetailGET(ctx, endpoint, token, op, &response); err != nil {
		return page, err
	}
	if response.Value == nil || (response.NextLink != "" && !validAzureARMContinuation(response.NextLink, path, version)) {
		return page, invalidDatabaseResponse(op, "Azure returned an invalid PostgreSQL server list or continuation link")
	}
	page.NextToken = response.NextLink
	page.Scanned = len(*response.Value)
	for _, server := range *response.Value {
		parts := strings.Split(strings.TrimPrefix(server.ID, "/"), "/")
		if len(parts) != 8 || !strings.EqualFold(parts[0], "subscriptions") || !strings.EqualFold(parts[1], subscription) || !strings.EqualFold(parts[2], "resourceGroups") || !strings.EqualFold(parts[4], "providers") || !strings.EqualFold(parts[5], "Microsoft.DBforPostgreSQL") || !strings.EqualFold(parts[6], "flexibleServers") || parts[3] == "" || server.Name == "" || !strings.EqualFold(parts[7], server.Name) || server.Location == "" {
			return provider.Page{Requests: 1}, invalidDatabaseResponse(op, "Azure returned an invalid PostgreSQL server identity or a server outside the configured subscription")
		}
		if !storageRegionAllowed(server.Location, a.profile.Regions) {
			continue
		}
		row := a.azurePostgreSQLDetailRow(server, subscription, parts[3])
		properties := server.Properties
		fields := map[string]any{
			"publicly_accessible":                     azureDatabaseSetting(properties.Network.PublicNetworkAccess),
			"geo_redundant_backup_enabled":            azureDatabaseSetting(properties.Backup.GeoRedundantBackup),
			"encryption_enabled":                      nil,
			"customer_managed_encryption_key_enabled": nil,
			"backup_enabled":                          nil,
			"backup_retention_days":                   nil,
		}
		fields["password_authentication_enabled"] = azureDatabaseSetting(properties.AuthConfig.PasswordAuth)
		fields["entra_authentication_enabled"] = azureDatabaseSetting(properties.AuthConfig.ActiveDirectoryAuth)
		if days := properties.Backup.BackupRetentionDays; days != nil && *days > 0 {
			fields["backup_enabled"], fields["backup_retention_days"] = true, *days
		}
		switch properties.DataEncryption.Type {
		case "SystemManaged":
			fields["encryption_enabled"], fields["customer_managed_encryption_key_enabled"] = true, false
		case "AzureKeyVault":
			fields["encryption_enabled"], fields["customer_managed_encryption_key_enabled"] = true, true
		}
		applyDatabasePosture(row, fields)
		page.Rows = append(page.Rows, row)
	}
	return page, nil
}

func azureDatabaseSetting(value string) any {
	switch strings.ToLower(value) {
	case "enabled":
		return true
	case "disabled":
		return false
	default:
		return nil
	}
}

func (a *azureAdapter) azurePostgreSQLDetailRow(detail azurePostgreSQLDetailResponse, subscription, resourceGroup string) map[string]any {
	row := newDeepDetailRow(a.Provider(), a.name, detail.ID, detail.Name, "dbforpostgresql", "Microsoft.DBforPostgreSQL/flexibleServers", "database", "database", detail.Location, subscription)
	row["state"] = strings.ToLower(detail.Properties.State)
	row["zone"] = detail.Properties.AvailabilityZone
	row["tags"] = stringTags(detail.Tags)
	row["scope"].(map[string]any)["resource_group_id"] = resourceGroup
	created := detail.SystemData.CreatedAt
	if created == "" {
		created = detail.Properties.CreateTime
	}
	setDetailTime(row, "created_at", created, time.RFC3339, time.RFC3339Nano)
	setDetailTime(row, "updated_at", detail.SystemData.LastModifiedAt, time.RFC3339, time.RFC3339Nano)
	attributes := row["attributes"].(map[string]any)
	attributes["engine"] = "postgresql"
	attributes["engine_version"] = detail.Properties.Version
	attributes["instance_type"] = detail.SKU.Name
	attributes["storage_gb"] = detail.Properties.Storage.StorageSizeGB
	attributes["billing_mode"] = detail.SKU.Tier
	attributes["subnet_id"] = detail.Properties.Network.DelegatedSubnetResourceID
	setPosture(row, "encryption_enabled", detail.Properties.DataEncryption.Type != "")
	setPosture(row, "backup_enabled", valueOrZero(detail.Properties.Backup.BackupRetentionDays) > 0)
	setPosture(row, "backup_retention_days", valueOrZero(detail.Properties.Backup.BackupRetentionDays))
	setPosture(row, "geo_redundant_backup_enabled", strings.EqualFold(detail.Properties.Backup.GeoRedundantBackup, "Enabled"))
	setPosture(row, "multi_zone", strings.Contains(strings.ToLower(detail.Properties.HighAvailability.Mode), "zone") || detail.Properties.HighAvailability.StandbyAvailabilityZone != "")
	setPosture(row, "publicly_accessible", strings.EqualFold(detail.Properties.Network.PublicNetworkAccess, "Enabled"))
	setPosture(row, "private_endpoint_enabled", detail.Properties.Network.DelegatedSubnetResourceID != "" || detail.Properties.Network.PrivateDNSEntryResourceID != "")
	setPosture(row, "storage_auto_resize", strings.EqualFold(detail.Properties.Storage.AutoGrow, "Enabled"))
	evidence := map[string]any{}
	for field, raw := range map[string]string{"password_authentication_enabled": detail.Properties.AuthConfig.PasswordAuth, "entra_authentication_enabled": detail.Properties.AuthConfig.ActiveDirectoryAuth} {
		value := azureDatabaseSetting(raw)
		evidence[field] = databaseToggleEvidence(value != nil)
		if value != nil {
			setPosture(row, field, value)
		}
	}
	attributes["evidence"] = evidence
	row["native"].(map[string]any)["instance_type"] = detail.SKU.Name
	return row
}

func (a *azureAdapter) azureAKSDetailRow(detail azureAKSDetailResponse, subscription, resourceGroup string) map[string]any {
	row := newDeepDetailRow(a.Provider(), a.name, detail.ID, detail.Name, "containerservice", "Microsoft.ContainerService/managedClusters", "kubernetes", "cluster", detail.Location, subscription)
	row["state"] = strings.ToLower(detail.Properties.ProvisioningState)
	row["tags"] = stringTags(detail.Tags)
	row["scope"].(map[string]any)["resource_group_id"] = resourceGroup
	setDetailTime(row, "created_at", detail.SystemData.CreatedAt, time.RFC3339, time.RFC3339Nano)
	setDetailTime(row, "updated_at", detail.SystemData.LastModifiedAt, time.RFC3339, time.RFC3339Nano)
	version := detail.Properties.CurrentKubernetesVersion
	if version == "" {
		version = detail.Properties.KubernetesVersion
	}
	attributes := row["attributes"].(map[string]any)
	attributes["version"] = version
	attributes["network_plugin"] = detail.Properties.NetworkProfile.NetworkPlugin
	attributes["network_policy"] = detail.Properties.NetworkProfile.NetworkPolicy
	attributes["service_cidr"] = detail.Properties.NetworkProfile.ServiceCIDR
	attributes["pod_cidr"] = detail.Properties.NetworkProfile.PodCIDR
	attributes["support_type"] = detail.Properties.SupportPlan
	subnets, pools, zones := []string{}, []string{}, []string{}
	for _, pool := range detail.Properties.AgentPoolProfiles {
		pools = append(pools, pool.Name)
		subnets = append(subnets, pool.VnetSubnetID)
		zones = append(zones, pool.AvailabilityZones...)
	}
	setRelated(row, "node_pool_ids", pools)
	setRelated(row, "subnet_ids", subnets)
	setRelated(row, "availability_zones", zones)
	access := detail.Properties.APIServerAccessProfile
	if access.EnablePrivateCluster != nil {
		setPosture(row, "private_endpoint_enabled", *access.EnablePrivateCluster)
		setPosture(row, "public_endpoint_enabled", !*access.EnablePrivateCluster)
	}
	if access.AuthorizedIPRanges != nil {
		setPosture(row, "authorized_source_cidrs", access.AuthorizedIPRanges)
	}
	if access.EnablePrivateClusterPublicFQDN != nil {
		setPosture(row, "private_cluster_public_fqdn_enabled", *access.EnablePrivateClusterPublicFQDN)
	}
	setPostureBool(row, "local_accounts_disabled", detail.Properties.DisableLocalAccounts)
	setPostureBool(row, "rbac_enabled", detail.Properties.EnableRBAC)
	setPosture(row, "run_command_disabled", detail.Properties.APIServerAccessProfile.DisableRunCommand)
	setPostureBool(row, "security_monitoring_enabled", detail.Properties.SecurityProfile.Defender.SecurityMonitoring.Enabled)
	if kms := detail.Properties.SecurityProfile.AzureKeyVaultKMS; kms != nil {
		setPostureBool(row, "secrets_kms_encryption_enabled", kms.Enabled)
		if kms.Enabled != nil && *kms.Enabled && kms.KeyID != "" {
			setPosture(row, "customer_managed_secrets_encryption", true)
		}
	}
	return row
}

func stringTags(values map[string]string) map[string]any {
	result := make(map[string]any, len(values))
	for key, value := range values {
		result[key] = value
	}
	return result
}
