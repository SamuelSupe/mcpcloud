package tencent

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func (a *tencentAdapter) readRegionalDisk(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	r, err := shared.PlanRegionalDiskRead(a.profile, a.name, a.Provider(), req)
	if err != nil {
		return provider.Page{}, err
	}
	verified, err := shared.OpenVerifiedRegionalClient(ctx, a.openGroupRules, r.Target)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	cred, err := a.credential()
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	client := newTencentCommonClient(cred, r.Target.Region, "cbs.tencentcloudapi.com")
	action, idKey := "DescribeDisks", "DiskIds"
	if r.Kind == "snapshot" {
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
	if err := verified.(tencentGroupRuleClient).send(ctx, client, "cbs", "2017-03-12", action, map[string]any{idKey: []string{r.Id}}, &response); err != nil {
		return page, err
	}
	items := response.DiskSet
	if r.Kind == "snapshot" {
		items = response.SnapshotSet
	}
	if len(items) != 1 {
		if items != nil && len(items) == 0 {
			return page, shared.DeepNotFound(req.Operation, r.Kind)
		}
		return page, r.Target.InvalidResponse("Tencent CBS did not return exactly one matching resource")
	}
	item := items[0]
	id, name, typ := item.DiskId, item.DiskName, "QCS::CBS::Disk"
	if r.Kind == "snapshot" {
		id, name, typ = item.SnapshotId, item.SnapshotName, "QCS::CBS::Snapshot"
	}
	row, err := r.Row(id, name, typ, item.Encrypt, item.KmsKeyId != "")
	if err != nil {
		return page, err
	}
	if r.Kind == "snapshot" {
		shared.SetRelated(row, "volume_ids", []string{item.DiskId})
	} else {
		shared.SetRelated(row, "instance_ids", append(item.InstanceIdList, item.InstanceId))
		if item.EncryptType == "ENCRYPT_V1" || item.EncryptType == "ENCRYPT_V2" {
			row["attributes"].(map[string]any)["encryption_generation"] = item.EncryptType
		}
	}
	page.Rows, page.Scanned = []map[string]any{row}, 1
	r.CollectKeyManager(req, &page, row, item.KmsKeyId, 1, func() (string, int, error) {
		return verified.(tencentGroupRuleClient).keyManager(ctx, cred, r.Target.Region, item.KmsKeyId)
	})
	return page, nil
}
