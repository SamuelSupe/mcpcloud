package providers

import (
	"encoding/json"
	"encoding/xml"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"strings"
	"testing"
)

func TestBlobXMLPreservesSizeDropsArbitraryMetadata(t *testing.T) {
	var data shared.BlobList
	err := xml.Unmarshal([]byte(`<EnumerationResults><Blobs><Blob><Name>folder/probe.txt</Name><Properties><Content-Length>17</Content-Length><BlobType>BlockBlob</BlobType><Last-Modified>date</Last-Modified></Properties><Metadata><secret>hidden</secret></Metadata></Blob></Blobs><NextMarker>opaque-next</NextMarker></EnumerationResults>`), &data)
	if err != nil || len(data.Blobs) != 1 || data.Blobs[0].Properties.Size != 17 || data.Next != "opaque-next" {
		t.Fatalf("decode: %+v %v", data, err)
	}
	raw, _ := json.Marshal(data)
	if strings.Contains(string(raw), "hidden") {
		t.Fatal("metadata leaked")
	}
}

func TestObjectContinuationBounded(t *testing.T) {
	spec, _ := shared.DeepDetailFor(model.ProviderGCP, "gcp.storage.objects.list")
	req := provider.NativeRequest{Params: map[string]any{"project_id": "project", "bucket": "bucket"}, PageToken: "opaque/+?next"}
	if err := shared.ValidateObjectList(req, spec); err != nil {
		t.Fatal(err)
	}
	req.PageToken = strings.Repeat("x", 8193)
	if shared.ValidateObjectList(req, spec) == nil {
		t.Fatal("oversized continuation accepted")
	}
	req.PageToken = "bad\r\n"
	if shared.ValidateObjectList(req, spec) == nil {
		t.Fatal("control characters accepted")
	}
}
