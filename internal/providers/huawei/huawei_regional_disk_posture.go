package huawei

import (
	"context"
	"errors"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"github.com/huaweicloud/huaweicloud-sdk-go-v3/core/sdkerr"
	evs "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/evs/v2"
	evsmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/evs/v2/model"
	evsregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/evs/v2/region"
	"net/http"
)

func (a *huaweiAdapter) readRegionalDisk(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	r, err := shared.PlanRegionalDiskRead(a.profile, a.name, a.Provider(), req)
	if err != nil {
		return provider.Page{}, err
	}
	reg, err := evsregion.SafeValueOf(r.Target.Region)
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_region", Operation: req.Operation, Message: "Huawei EVS SDK does not recognize this region"}
	}
	credential, err := a.huaweiBasicCredential(req.Operation, r.Target.Account)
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
	if r.Kind == "snapshot" {
		request := &evsmodel.ShowSnapshotRequest{SnapshotId: r.Id}
		out, err := service.ShowSnapshot(request)
		if err != nil {
			var upstream *sdkerr.ServiceResponseError
			if !errors.As(err, &upstream) || upstream.StatusCode != http.StatusNotFound {
				return page, huaweiScopedReadError(ctx, req.Operation, "EVS snapshot", err)
			}
			if req.RequestBudget == 1 {
				return page, &provider.Error{Code: "query_budget_exceeded", Operation: req.Operation, ResourceID: r.Id, Message: "no remaining request to check the standard EVS snapshot API"}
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
			if value == nil || value.ProjectID != r.Target.Account {
				return page, r.Target.InvalidResponse("Huawei EVS standard snapshot did not match the selected project")
			}
			id, name, typ, project = value.ID, value.Name, "evs.snapshots", value.ProjectID
			volumes, encrypted, key = []string{value.VolumeID}, value.Encrypted, value.CMKID
			category, algorithm = value.Category, value.EncryptAlgorithm
		} else if out.Snapshot != nil {
			value := out.Snapshot
			id, name, typ, project = shared.Deref(value.Id), shared.Deref(value.Name), "evs.snapshots", shared.Deref(value.OsExtendedSnapshotAttributesprojectId)
			if value.Metadata != nil {
				metadata, _ = (*value.Metadata).(map[string]any)
			}
			volumes = []string{shared.Deref(value.VolumeId)}
		}
	} else {
		out, err := service.ShowVolume(&evsmodel.ShowVolumeRequest{VolumeId: r.Id})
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
	if project != "" && project != r.Target.Account {
		return page, r.Target.InvalidResponse("Huawei EVS returned a resource outside the selected project")
	}
	if flag := fmt.Sprint(metadata["__system__encrypted"]); encrypted == nil && (flag == "0" || flag == "1") {
		value := flag == "1"
		encrypted = &value
	}
	if key == "" {
		key, _ = metadata["__system__cmkid"].(string)
	}
	row, err := r.Row(id, name, typ, encrypted, key != "")
	if err != nil {
		return page, err
	}
	shared.SetRelated(row, "volume_ids", volumes)
	shared.SetRelated(row, "snapshot_ids", snapshots)
	shared.SetRelated(row, "instance_ids", instances)
	attrs := row["attributes"].(map[string]any)
	if category == "standard" || category == "flash" {
		attrs["snapshot_category"] = category
	}
	if algorithm != "" {
		attrs["encryption_algorithm"] = algorithm
	}
	page.Rows, page.Scanned = []map[string]any{row}, 1
	r.CollectKeyManager(req, &page, row, key, 1, func() (string, int, error) {
		return huaweiKeyManager(ctx, r.Target, credential, key)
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
			return shared.DeepNotFound(op, resource)
		case http.StatusForbidden:
			return &provider.Error{Code: "permission_denied", Operation: op, Message: "Huawei denied the " + resource + " read"}
		}
	}
	return huaweiSourceError(op, err)
}
