package gcp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"golang.org/x/oauth2"
	"io"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providerkit"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"net"
	"net/http"
	"net/url"
	"time"
)

func init() {
	shared.DeepDetailCatalog[model.ProviderGCP] = append(shared.DeepDetailCatalog[model.ProviderGCP], shared.DeepDetailSpec{Operation: "gcp.kubernetes.nodes.list", Service: "container", Domain: "live_nodes", Kind: "node", Description: "List actual Kubernetes Nodes with original read-only Google identity", Parameters: shared.DetailParameters("project_id", "location", "cluster"), Required: []string{"project_id", "location", "cluster"}})
}

func (a *gcpAdapter) readLiveNodes(ctx context.Context, req provider.NativeRequest, spec shared.DeepDetailSpec) (provider.Page, error) {
	if err := shared.ValidateDeepDetailRequest(spec, req); err != nil {
		return provider.Page{}, err
	}
	podParams := ""
	if spec.Domain == "live_pods" {
		var err error
		podParams, err = shared.PodQuery(req, a.name)
		if err != nil {
			return provider.Page{}, err
		}
	}
	project, err := shared.NativeIdentifier(req.Params, "project_id")
	if err != nil {
		return provider.Page{}, err
	}
	project, err = shared.ExactDetailScope(a.configuredProjects(), project, spec.Operation, "project_id")
	if err != nil {
		return provider.Page{}, err
	}
	location, err := shared.NativeIdentifier(req.Params, "location")
	if err != nil {
		return provider.Page{}, err
	}
	if _, err := shared.VerifyDetailRegion(gcpRegionForLocation(location), req.Region, a.profile.Regions, spec.Operation); err != nil {
		return provider.Page{}, err
	}
	cluster, err := shared.NativeIdentifier(req.Params, "cluster")
	if err != nil {
		return provider.Page{}, err
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, err
	}
	var detail struct {
		Endpoint   string `json:"endpoint"`
		MasterAuth struct {
			CA string `json:"clusterCaCertificate"`
		} `json:"masterAuth"`
	}
	endpoint := "https://container.googleapis.com/v1/projects/" + url.PathEscape(project) + "/locations/" + url.PathEscape(location) + "/clusters/" + url.PathEscape(cluster)
	if err = gcpJSONRequest(ctx, client, http.MethodGet, endpoint, nil, spec.Operation, &detail); err != nil {
		return provider.Page{}, err
	}
	ip := net.ParseIP(detail.Endpoint)
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsPrivate() {
		return provider.Page{}, fmt.Errorf("live nodes require a public IP cluster endpoint")
	}
	cert, err := base64.StdEncoding.DecodeString(detail.MasterAuth.CA)
	if err != nil {
		return provider.Page{}, fmt.Errorf("invalid cluster CA")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		return provider.Page{}, fmt.Errorf("invalid cluster CA")
	}
	auth, ok := client.Transport.(*oauth2.Transport)
	if !ok {
		return provider.Page{}, fmt.Errorf("unsupported authentication transport")
	}
	var transport *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
		transport = base.Clone()
	} else {
		transport = &http.Transport{Proxy: http.ProxyFromEnvironment}
	}
	transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	transport.DisableKeepAlives = true
	defer transport.CloseIdleConnections()
	kube := &http.Client{Transport: &oauth2.Transport{Source: auth.Source, Base: transport}, Timeout: 30 * time.Second, CheckRedirect: providerkit.NoRedirect}
	resource := "nodes"
	if spec.Domain == "live_pods" {
		resource = "pods"
	}
	query := "limit=500"
	if spec.Domain == "live_pods" {
		query = podParams
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+net.JoinHostPort(detail.Endpoint, "443")+"/api/v1/"+resource+"?"+query, nil)
	if err != nil {
		return provider.Page{}, err
	}
	response, err := kube.Do(request)
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "cluster_connection_error", Operation: spec.Operation, Message: "cluster API connection or certificate validation failed"}
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return provider.Page{}, &provider.Error{Code: "cluster_api_error", Operation: spec.Operation, Message: fmt.Sprintf("Kubernetes list HTTP %d", response.StatusCode)}
	}
	if spec.Domain == "live_pods" {
		return shared.DecodeLivePods(response.Body, a.Provider(), a.name, project, gcpRegionForLocation(location), cluster, req)
	}
	var list struct {
		Items    []shared.LiveNode `json:"items"`
		Metadata struct {
			Continue string `json:"continue"`
		} `json:"metadata"`
	}
	if err = json.NewDecoder(io.LimitReader(response.Body, 8<<20)).Decode(&list); err != nil {
		return provider.Page{}, fmt.Errorf("invalid node response")
	}
	if list.Metadata.Continue != "" {
		return provider.Page{}, fmt.Errorf("node list exceeds supported limit; incomplete list rejected")
	}
	return shared.LiveNodeRows(a.name, project, gcpRegionForLocation(location), cluster, list.Items), nil
}
