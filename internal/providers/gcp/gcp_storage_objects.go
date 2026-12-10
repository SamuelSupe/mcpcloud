package gcp

import (
	"context"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net/http"
	"net/url"
	"strconv"
)

func (a *gcpAdapter) readObjects(ctx context.Context, req provider.NativeRequest, spec shared.DeepDetailSpec) (provider.Page, error) {
	if err := shared.ValidateObjectList(req, spec); err != nil {
		return provider.Page{}, err
	}
	// Bucket metadata verifies the configured project's ownership before data-plane access.
	bucketSpec, _ := shared.DeepDetailFor(a.Provider(), "gcp.storage.buckets.get")
	copy := req
	copy.PageToken = ""
	bucketPage, err := a.readStorageDetail(ctx, copy, bucketSpec)
	if err != nil {
		return provider.Page{}, err
	}
	bucket, _ := shared.NativeIdentifier(req.Params, "bucket")
	project, _ := shared.NativeIdentifier(req.Params, "project_id")
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, fmt.Errorf("storage credential unavailable")
	}
	clientCopy := *client
	clientCopy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	query := url.Values{"projection": {"noAcl"}, "maxResults": {strconv.Itoa(shared.ObjectPageSize(req.Limit))}, "fields": {"nextPageToken,items(name,bucket,size,generation,metageneration,storageClass,timeCreated,updated,etag)"}}
	if req.PageToken != "" {
		query.Set("pageToken", req.PageToken)
	}
	var data struct {
		Items []struct {
			Name           string `json:"name"`
			Bucket         string `json:"bucket"`
			Size           string `json:"size"`
			Generation     string `json:"generation"`
			Metageneration string `json:"metageneration"`
			StorageClass   string `json:"storageClass"`
			Created        string `json:"timeCreated"`
			Updated        string `json:"updated"`
			ETag           string `json:"etag"`
		} `json:"items"`
		Next string `json:"nextPageToken"`
	}
	if err = gcpJSONRequest(ctx, &clientCopy, http.MethodGet, "https://storage.googleapis.com/storage/v1/b/"+url.PathEscape(bucket)+"/o?"+query.Encode(), nil, spec.Operation, &data); err != nil {
		return provider.Page{}, &provider.Error{Code: "storage_api_error", Operation: spec.Operation, Message: "GCS object metadata request failed"}
	}
	if len(data.Items) > shared.ObjectPageSize(req.Limit) || (data.Next != "" && data.Next == req.PageToken) {
		return provider.Page{}, fmt.Errorf("invalid object pagination")
	}
	page := provider.Page{Requests: 3, Scanned: len(data.Items), NextToken: data.Next}
	region, _ := bucketPage.Rows[0]["region"].(string)
	for _, o := range data.Items {
		size, e := strconv.ParseUint(o.Size, 10, 64)
		if e != nil || o.Bucket != bucket {
			return provider.Page{}, fmt.Errorf("invalid object size or bucket")
		}
		page.Rows = append(page.Rows, shared.ObjectRow(a.Provider(), a.name, project, region, "//storage.googleapis.com/"+bucket, o.Name, map[string]any{"size_bytes": size, "generation": o.Generation, "metageneration": o.Metageneration, "storage_class": o.StorageClass, "created_at": o.Created, "updated_at": o.Updated, "etag": o.ETag}))
	}
	return page, nil
}
