package alibaba

import (
	"context"
	"encoding/json"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	aliecs "github.com/aliyun/alibaba-cloud-sdk-go/services/ecs"
)

func (a *alibabaAdapter) readRegionalDisk(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	r, err := shared.PlanRegionalDiskRead(a.profile, a.name, a.Provider(), req)
	if err != nil {
		return provider.Page{}, err
	}
	verified, err := shared.OpenVerifiedRegionalClient(ctx, a.openGroupRules, r.Target)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	signed := verified.(alibabaGroupRuleClient)
	ids, _ := json.Marshal([]string{r.Id})
	page := provider.Page{Requests: 2}
	type diskEvidence struct {
		DiskId, SnapshotId, DiskName, SnapshotName, RegionId, InstanceId, SourceDiskId, SourceSnapshotId, KMSKeyId string
		Encrypted                                                                                                  *bool
		Attachments                                                                                                struct{ Attachment []struct{ InstanceId string } }
	}
	var values []diskEvidence
	if r.Kind == "snapshot" {
		read := aliecs.CreateDescribeSnapshotsRequest()
		read.Scheme, read.RegionId, read.SnapshotIds = "https", r.Target.Region, string(ids)
		setAlibabaTimeout(ctx, read.RpcRequest)
		out := aliecs.CreateDescribeSnapshotsResponse()
		if err := signed.client.DoAction(read, out); err != nil {
			return page, signed.apiError(ctx, err)
		}
		var response struct {
			Snapshots struct{ Snapshot []diskEvidence }
		}
		if json.Unmarshal(out.GetHttpContentBytes(), &response) != nil || response.Snapshots.Snapshot == nil {
			return page, r.Target.InvalidResponse("Alibaba ECS omitted the snapshot list")
		}
		values = response.Snapshots.Snapshot
	} else {
		read := aliecs.CreateDescribeDisksRequest()
		read.Scheme, read.RegionId, read.DiskIds = "https", r.Target.Region, string(ids)
		setAlibabaTimeout(ctx, read.RpcRequest)
		out := aliecs.CreateDescribeDisksResponse()
		if err := signed.client.DoAction(read, out); err != nil {
			return page, signed.apiError(ctx, err)
		}
		var response struct{ Disks struct{ Disk []diskEvidence } }
		if json.Unmarshal(out.GetHttpContentBytes(), &response) != nil || response.Disks.Disk == nil {
			return page, r.Target.InvalidResponse("Alibaba ECS omitted the disk list")
		}
		values = response.Disks.Disk
	}
	if len(values) == 0 {
		return page, shared.DeepNotFound(r.Operation.Name, r.Kind)
	}
	if len(values) != 1 || values[0].RegionId != r.Target.Region {
		return page, r.Target.InvalidResponse("Alibaba ECS returned an unexpected resource or region")
	}
	value := values[0]
	id, name, typ := value.DiskId, value.DiskName, "ACS::ECS::Disk"
	if r.Kind == "snapshot" {
		id, name, typ = value.SnapshotId, value.SnapshotName, "ACS::ECS::Snapshot"
	}
	row, err := r.Row(id, name, typ, value.Encrypted, value.KMSKeyId != "")
	if err != nil {
		return page, err
	}
	instances := []string{value.InstanceId}
	for _, attachment := range value.Attachments.Attachment {
		instances = append(instances, attachment.InstanceId)
	}
	shared.SetRelated(row, "instance_ids", instances)
	shared.SetRelated(row, "volume_ids", []string{value.SourceDiskId})
	shared.SetRelated(row, "snapshot_ids", []string{value.SourceSnapshotId})
	page.Rows, page.Scanned = []map[string]any{row}, 1
	cost := 2
	if value.KMSKeyId == "alias/acs/ecs" {
		cost = 0
	}
	r.CollectKeyManager(req, &page, row, value.KMSKeyId, cost, func() (string, int, error) {
		return signed.keyManager(ctx, value.KMSKeyId)
	})
	return page, nil
}
