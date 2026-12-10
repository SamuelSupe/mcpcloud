package shared

import (
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"net/url"
	"regexp"
	"strings"
	"time"
)

func init() {
	DeepDetailCatalog[model.ProviderAzure] = append(DeepDetailCatalog[model.ProviderAzure], DeepDetailSpec{Operation: "azure.storage.blobs.list", Service: "storage", Domain: "objects", Kind: "object", Description: "List current Blob identities and size metadata; never read bodies or arbitrary metadata", Parameters: DetailParameters("subscription_id", "resource_group", "account", "container"), Required: []string{"subscription_id", "resource_group", "account", "container"}})
	DeepDetailCatalog[model.ProviderGCP] = append(DeepDetailCatalog[model.ProviderGCP], DeepDetailSpec{Operation: "gcp.storage.objects.list", Service: "storage", Domain: "objects", Kind: "object", Description: "List current object identities and size metadata after verifying bucket project; no bodies or arbitrary metadata", Parameters: DetailParameters("project_id", "bucket"), Required: []string{"project_id", "bucket"}})
}

type BlobList struct {
	Blobs []struct {
		Name       string `xml:"Name"`
		Properties struct {
			Size     int64  `xml:"Content-Length"`
			Type     string `xml:"BlobType"`
			Modified string `xml:"Last-Modified"`
			ETag     string `xml:"Etag"`
			Tier     string `xml:"AccessTier"`
		} `xml:"Properties"`
	} `xml:"Blobs>Blob"`
	Next string `xml:"NextMarker"`
}

func ObjectRow(cloud model.Provider, profile, scope, region, bucket, name string, attrs map[string]any) map[string]any {
	row := BaseRow(cloud, profile, bucket+"/objects/"+url.PathEscape(name), name, "storage", "object", region, scope, time.Now())
	row["domain"] = "storage"
	row["kind"] = "object"
	attrs["bucket"] = bucket
	attrs["data_source"] = "storage_data_plane_metadata"
	row["attributes"] = attrs
	return row
}

func ValidateObjectList(req provider.NativeRequest, spec DeepDetailSpec) error {
	copy := req
	copy.PageToken = ""
	if err := ValidateDeepDetailRequest(spec, copy); err != nil {
		return err
	}
	if len(req.PageToken) > 8192 || strings.ContainsAny(req.PageToken, "\r\n\x00") {
		return fmt.Errorf("invalid object continuation")
	}
	return nil
}

func ObjectPageSize(limit int) int {
	if limit < 1 {
		return 100
	}
	return min(limit, 100)
}

var StorageAccountPattern = regexp.MustCompile(`^[a-z0-9]{3,24}$`)

var StorageContainerPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`)
