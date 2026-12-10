package volcengine

import (
	"context"
	"github.com/volcengine/volcengine-go-sdk/service/storageebs"
	"github.com/volcengine/volcengine-go-sdk/volcengine/request"
	"github.com/volcengine/volcengine-go-sdk/volcengine/response"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func (a *volcengineAdapter) readRegionalDisk(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	r, err := shared.PlanRegionalDiskRead(a.profile, a.name, a.Provider(), req)
	if err != nil {
		return provider.Page{}, err
	}
	verified, err := shared.OpenVerifiedRegionalClient(ctx, a.openGroupRules, r.Target)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
	sess, err := a.session(r.Target.Region, req.Operation)
	if err != nil {
		return provider.Page{Requests: 1}, err
	}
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
	if r.Kind == "snapshot" {
		typ = "Volcengine::StorageEBS::Snapshot"
		read, _ = client.DescribeSnapshotsRequest(&storageebs.DescribeSnapshotsInput{SnapshotIds: []*string{&r.Id}})
	} else {
		read, _ = client.DescribeVolumesRequest(&storageebs.DescribeVolumesInput{VolumeIds: []*string{&r.Id}})
	}
	read.Data = &result
	read.SetContext(ctx)
	if err := read.Send(); err != nil {
		return page, verified.(volcengineGroupRuleClient).apiError(ctx, err)
	}
	items := result.Volumes
	if r.Kind == "snapshot" {
		items = result.Snapshots
	}
	if len(items) > 1 || (result.TotalCount != nil && *result.TotalCount != len(items)) || (result.Metadata != nil && result.Metadata.Region != "" && result.Metadata.Region != r.Target.Region) {
		return page, r.Target.InvalidResponse("EBS returned an inconsistent result or region")
	}
	if len(items) == 0 {
		return page, shared.DeepNotFound(r.Operation.Name, r.Kind)
	}
	item := items[0]
	id, name, related, instance := item.VolumeId, item.VolumeName, item.SourceSnapshotId, item.InstanceId
	if r.Kind == "snapshot" {
		id, name, related = item.SnapshotId, item.SnapshotName, item.VolumeId
	}
	row, err := r.Row(id, name, typ, item.Encrypted, item.KMSKeyId != "")
	if err != nil {
		return page, err
	}
	if r.Kind == "snapshot" {
		shared.SetRelated(row, "volume_ids", []string{related})
	} else {
		shared.SetRelated(row, "snapshot_ids", []string{related})
		shared.SetRelated(row, "instance_ids", []string{instance})
	}
	page.Rows, page.Scanned = []map[string]any{row}, 1
	signed := verified.(volcengineGroupRuleClient)
	if item.Encrypted != nil && (!*item.Encrypted || item.KMSKeyId != "") {
		if *item.Encrypted {
			verifyVolcengineEBSKey(r, ctx, req, &page, row, item.KMSKeyId, sess, signed)
		}
	} else {
		if item.Encrypted == nil {
			row["attributes"].(map[string]any)["evidence"].(map[string]any)["encrypted"] = "not_collected"
		}
		collectVolcengineDiskEncryption(r, ctx, req, &page, row, typ, item.KMSKeyId, sess, signed)
	}
	return page, nil
}
