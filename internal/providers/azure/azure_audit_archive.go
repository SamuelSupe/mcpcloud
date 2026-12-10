package azure

import (
	"context"
	"encoding/xml"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providerkit"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const azureActivityArchiveOperation = "azure.monitor.get_activity_log_archive_evidence"

const azureActivityContainer = "insights-activity-logs"

func azureActivityArchiveSpec() provider.Operation {
	op := shared.Operation(azureActivityArchiveOperation, model.ProviderAzure, "monitor", "Observe archived subscription Activity Logs from Azure Blob metadata for a UTC day", shared.DetailParameters("subscription_id", "storage_account_resource_id", "utc_day"))
	op.CollectsProviderPages = true
	return shared.OperationEvidence(op, "Microsoft.Insights/diagnosticSettings/read Microsoft.Storage/storageAccounts/read Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read",
		"attributes.posture.storage_account_resource_id attributes.posture.archive_utc_day attributes.posture.archive_observation attributes.posture.archive_objects_observed attributes.posture.latest_archive_object_modified_at attributes.evidence.delivery_status")
}

func (a *azureAdapter) readActivityArchive(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := azureActivityArchiveSpec()
	if err := shared.ValidateRegionalAudit(req, op); err != nil {
		return provider.Page{}, err
	}
	if !shared.AuditServiceAllowed(a.profile, op.Service) || !shared.StorageAccessAllowed(a.profile, "microsoft.storage") {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile must allow both monitoring and storage"}
	}
	day, err := shared.AuditArchiveDay(req, op.Name)
	if err != nil {
		return provider.Page{}, err
	}
	sub, _ := shared.NativeLiteral(req.Params, "subscription_id")
	storage, _ := shared.NativeLiteral(req.Params, "storage_account_resource_id")
	parts := strings.Split(storage, "/")
	if !azureACLPrincipalID.MatchString(sub) || len(parts) != 9 || !azureACLPrincipalID.MatchString(parts[2]) || !azureStorageAccountName.MatchString(parts[8]) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "expected one subscription and one exact ARM storage account ID"}
	}
	path, _, valid := azureStorageAccountPath(storage, parts[2])
	if !valid {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "invalid ARM storage account ID"}
	}
	if _, err := shared.ExactDetailScope(a.profile.Scopes.Subscriptions, sub, op.Name, "subscription_id"); err != nil {
		return provider.Page{}, err
	}
	if _, err := shared.ExactDetailScope(a.profile.Scopes.Subscriptions, parts[2], op.Name, "storage subscription"); err != nil {
		return provider.Page{}, err
	}
	resource := "/subscriptions/" + sub
	row := shared.NewDeepDetailRow(a.Provider(), a.name, resource, sub, op.Service, "Microsoft.Insights/ActivityLog", "logging", "log_group", "global", sub)
	page := provider.Page{Rows: []map[string]any{row}, Scanned: 1}
	state := shared.AuditBatchEvidence(row)
	shared.SetPosture(row, "storage_account_resource_id", storage)
	shared.SetPosture(row, "archive_utc_day", day.Format(time.DateOnly))
	fail := func(err error) (provider.Page, error) {
		shared.AuditBatchIssue(&page, state, op.Name, resource, err)
		return page, nil
	}
	matched, err := a.hasActivityDestination(ctx, &page, req.RequestBudget, resource, "storage_account", storage, op.Name)
	if err != nil {
		return fail(err)
	}
	if !matched {
		state["delivery_status"] = "not_configured"
		return page, nil
	}
	if req.RequestBudget > 0 && req.RequestBudget-page.Requests < 2 {
		return fail(&provider.Error{Code: "query_budget_exceeded"})
	}
	token, err := a.accessToken(ctx, op.Name)
	if err != nil {
		return fail(err)
	}
	var account azureStorageAccessResource
	page.Requests++
	if err := azureDetailGET(ctx, azureStorageURL(path), token, op.Name, &account); err != nil {
		return fail(err)
	}
	if !strings.EqualFold(account.ID, storage) {
		return fail(shared.InvalidDatabaseResponse(op.Name, "ARM returned a different storage account"))
	}
	if _, err := verifyAzureResourceRegion(account.Location, req.Region, a.profile.Regions, op.Name); err != nil {
		return fail(err)
	}
	token, err = a.tokenForScope(ctx, op.Name, "https://storage.azure.com/.default")
	if err != nil {
		return fail(err)
	}

	prefix := "resourceId=/SUBSCRIPTIONS/" + strings.ToLower(sub) + day.Format("/y=2006/m=01/d=02/")
	endpoint := url.URL{Scheme: "https", Host: parts[8] + ".blob.core.windows.net", Path: "/" + azureActivityContainer}
	if err := shared.CollectAuditArchive(ctx, req, &page, row, []string{prefix}, func(prefix, marker string, archive shared.AuditArchiveObservation) (string, error) {
		return listAzureActivityArchive(ctx, endpoint, token, prefix, marker, op.Name, archive)
	}); err != nil {
		return fail(err)
	}
	state["delivery_status"] = "collected"
	return page, nil
}

func listAzureActivityArchive(ctx context.Context, endpoint url.URL, token, prefix, marker, op string, archive shared.AuditArchiveObservation) (string, error) {
	query := url.Values{"comp": {"list"}, "restype": {"container"}, "prefix": {prefix}, "maxresults": {"100"}}
	if marker != "" {
		query.Set("marker", marker)
	}
	endpoint.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return "", err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("x-ms-version", "2023-08-03")
	request.Header.Set("x-ms-date", time.Now().UTC().Format(http.TimeFormat))
	client := providerkit.SafeHTTPClient()
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound && response.Header.Get("x-ms-error-code") == "ContainerNotFound" && marker == "" {
		return "", nil
	}
	if response.StatusCode != http.StatusOK {
		return "", shared.StorageHTTPError(op, "Azure Activity archive listing failed", response.StatusCode)
	}
	var list struct {
		XMLName   xml.Name `xml:"EnumerationResults"`
		Container string   `xml:"ContainerName,attr"`
		Prefix    string
		Blobs     *struct {
			Items []struct {
				Name       string
				Properties struct {
					Modified string `xml:"Last-Modified"`
					Size     *int64 `xml:"Content-Length"`
				}
			} `xml:"Blob"`
		}
		NextMarker *string
	}
	if err := xml.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&list); err != nil ||
		list.Container != azureActivityContainer || list.Prefix != prefix || list.Blobs == nil || len(list.Blobs.Items) > 100 || list.NextMarker == nil || len(*list.NextMarker) > 4096 {
		return "", shared.InvalidDatabaseResponse(op, "Azure returned invalid Activity archive metadata")
	}
	for _, blob := range list.Blobs.Items {
		relative, ok := strings.CutPrefix(blob.Name, prefix)
		if !ok {
			return "", shared.InvalidDatabaseResponse(op, "Azure returned a blob outside the Activity archive prefix")
		}
		if _, err := time.Parse("h=15/m=00/PT1H.json", relative); err != nil {
			continue
		}
		modified, err := http.ParseTime(blob.Properties.Modified)
		if err != nil || blob.Properties.Size == nil || *blob.Properties.Size < 0 {
			return "", shared.InvalidDatabaseResponse(op, "Azure omitted Activity archive object properties")
		}
		if *blob.Properties.Size > 0 {
			archive.Add(blob.Name, modified)
		}
	}
	return *list.NextMarker, nil
}
