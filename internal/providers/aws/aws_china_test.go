package aws

import (
	"context"
	"encoding/json"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"github.com/aws/aws-sdk-go-v2/service/resourceexplorer2/types"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAWSCostExplorerRegion(t *testing.T) {
	for _, tc := range []struct {
		name    string
		regions []string
		want    string
	}{
		{name: "commercial", regions: []string{"ap-southeast-1"}, want: "us-east-1"},
		{name: "china ningxia", regions: []string{"cn-northwest-1"}, want: "cn-northwest-1"},
		{name: "china beijing", regions: []string{"cn-north-1"}, want: "cn-northwest-1"},
		{name: "china after wildcard", regions: []string{"*", "cn-north-1"}, want: "cn-northwest-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := awsCostExplorerRegion(tc.regions); got != tc.want {
				t.Fatalf("awsCostExplorerRegion(%v) = %q, want %q", tc.regions, got, tc.want)
			}
		})
	}
}

func TestAWSCostGroupsRequireBillingDateAndAmount(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_SESSION_TOKEN", "")
	end := time.Date(2026, 10, 2, 0, 0, 0, 0, time.UTC)
	start := end.Add(-24 * time.Hour)
	for _, tc := range []struct {
		date, metric string
		valid        bool
	}{
		{"2026-10-01", `{"Amount":"0.125","Unit":"USD"}`, true},
		{"", `{"Amount":"0.125","Unit":"USD"}`, false},
		{"2026-10-01", `{"Unit":"USD"}`, false},
		{"2026-10-01", `{"Amount":"0.125"}`, false},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/x-amz-json-1.1")
			_, _ = w.Write([]byte(`{"ResultsByTime":[{"TimePeriod":{"Start":"` + tc.date + `"},"Groups":[{"Keys":["Compute","123456789012"],"Metrics":{"UnblendedCost":` + tc.metric + `}}]}]}`))
		}))
		t.Setenv("AWS_ENDPOINT_URL_COST_EXPLORER", server.URL)
		a := &awsAdapter{name: "costs", profile: shared.EnvCredentialProfile(nil)}
		page, err := a.queryCosts(t.Context(), provider.QueryRequest{Start: &start, End: &end})
		server.Close()
		if tc.valid {
			if err != nil || len(page.Rows) != 1 || page.Rows[0]["date"] != tc.date {
				t.Fatalf("valid cost: %+v, %v", page, err)
			}
		} else if !shared.HasProviderErrorCode(err, "invalid_provider_response") || len(page.Rows) != 0 {
			t.Errorf("incomplete cost group %+v produced %d rows, err=%v", tc, len(page.Rows), err)
		}
	}
}

func TestAWSNativeProductTypeBoundaries(t *testing.T) {
	instanceSpec, ok := shared.NativeProductFor(model.ProviderAWS, "aws.compute.list_instances")
	if !ok {
		t.Fatal("missing AWS instance product operation")
	}
	page, err := shared.CompleteNativeProduct(provider.Page{Rows: []map[string]any{
		{"domain": "compute", "kind": "instance", "native": map[string]any{"resource_type": "AWS::EC2::Instance"}},
		{"domain": "compute", "kind": "instance", "native": map[string]any{"resource_type": "ec2:instance"}},
		{"domain": "compute", "kind": "instance", "native": map[string]any{"resource_type": "AWS::EC2::EC2Fleet"}},
		{"domain": "compute", "kind": "instance", "native": map[string]any{"resource_type": "ec2:snapshot"}},
		{"domain": "compute", "kind": "instance", "native": map[string]any{"resource_type": "ec2:security-group"}},
	}}, nil, instanceSpec, "aws.compute.list_instances")
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Rows) != 2 {
		t.Fatalf("AWS instance rows = %d, want 2", len(page.Rows))
	}

	clusterSpec, ok := shared.NativeProductFor(model.ProviderAWS, "aws.kubernetes.list_resources")
	if !ok {
		t.Fatal("missing AWS Kubernetes product operation")
	}
	page, err = shared.CompleteNativeProduct(provider.Page{Rows: []map[string]any{
		{"domain": "kubernetes", "kind": "cluster", "native": map[string]any{"resource_type": "AWS::EKS::Cluster"}},
		{"domain": "kubernetes", "kind": "cluster", "native": map[string]any{"resource_type": "eks:deployment"}},
		{"domain": "kubernetes", "kind": "cluster", "native": map[string]any{"resource_type": "eks:replicaset"}},
	}}, nil, clusterSpec, "aws.kubernetes.list_resources")
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Rows) != 1 {
		t.Fatalf("AWS Kubernetes rows = %d, want 1", len(page.Rows))
	}
}

func TestAWSResourceExplorerProductClassification(t *testing.T) {
	a := &awsAdapter{name: "aws-test"}
	for _, tc := range []struct{ service, native, kind, product string }{
		{"ec2", "ec2:security-group", "security_group", "network.list_resources"},
		{"ec2", "ec2:elastic-ip", "public_ip", "network.list_resources"},
		{"ec2", "ec2:natgateway", "nat_gateway", "network.list_resources"},
		{"ec2", "AWS::EC2::NatGateway", "nat_gateway", "network.list_resources"},
		{"ec2", "ec2:network-interface", "network_interface", "network.list_resources"},
		{"elasticloadbalancing", "elasticloadbalancing:loadbalancer/app", "load_balancer", "network.list_resources"},
		{"elasticache", "elasticache:replicationgroup", "cache", "database.list_resources"},
		{"elasticache", "elasticache:cluster", "cache", "database.list_resources"},
		{"iam", "AWS::IAM::ManagedPolicy", "policy", "iam.list_resources"},
		{"iam", "AWS::IAM::Group", "group", "iam.list_resources"},
		{"iam", "iam:group", "group", "iam.list_resources"},
		{"iam", "iam:user", "user", "iam.list_resources"},
		{"ec2", "ec2:fleet", "resource", ""},
		{"eks", "eks:deployment", "resource", ""},
		{"rds", "rds:snapshot", "resource", ""},
		{"cloudformation", "AWS::CloudFormation::Stack", "resource", ""},
		{"autoscaling", "autoscaling:autoScalingGroup", "resource", ""},
	} {
		resource := types.Resource{Service: &tc.service, ResourceType: &tc.native}
		if tc.native == "ec2:security-group" {
			resource.CfnResourceType = new(string)
		}
		if strings.HasPrefix(tc.native, "AWS::") {
			resource.CfnResourceType, resource.ResourceType = &tc.native, nil
		}
		row := a.awsRow(resource, shared.StableObservedTime)
		if row["kind"] != tc.kind {
			t.Errorf("%s normalized to %s/%s, want %s", tc.native, row["domain"], row["kind"], tc.kind)
		}
		if tc.product == "" {
			continue
		}
		op := "aws." + tc.product
		spec, _ := shared.NativeProductFor(model.ProviderAWS, op)
		page, err := shared.CompleteNativeProduct(provider.Page{Rows: []map[string]any{row}}, nil, spec, op)
		if err != nil || len(page.Rows) != 1 {
			t.Errorf("%s lost from %s, err=%v", tc.native, op, err)
		}
	}
}

func TestAWSMetricUnits(t *testing.T) {
	for _, tc := range []struct {
		namespace string
		metric    string
		want      string
	}{
		{namespace: "AWS/EC2", metric: "CPUUtilization", want: "%"},
		{namespace: "AWS/EC2", metric: "NetworkIn", want: "Bytes"},
		{namespace: "AWS/RDS", metric: "ReadIOPS", want: "Count/Second"},
		{namespace: "AWS/RDS", metric: "DiskQueueDepth", want: "Count"},
		{namespace: "Custom/App", metric: "CPUUtilization", want: ""},
	} {
		if got := awsMetricUnit(tc.namespace, tc.metric); got != tc.want {
			t.Fatalf("awsMetricUnit(%q, %q) = %q, want %q", tc.namespace, tc.metric, got, tc.want)
		}
	}
}

func TestAWSIAMQueryPushesServiceFilter(t *testing.T) {
	queries := make(chan string, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct{ QueryString string }
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		queries <- body.QueryString
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"Resources":[{"Arn":"arn:aws:iam::123456789012:role/test","Service":"iam","ResourceType":"iam:role","Region":"global","OwningAccountId":"123456789012"}]}`))
	}))
	defer server.Close()
	t.Setenv("AWS_ENDPOINT_URL_RESOURCE_EXPLORER_2", server.URL)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_SESSION_TOKEN", "")
	a := &awsAdapter{name: "iam", profile: shared.EnvCredentialProfile(nil)}
	a.profile.Scopes.Accounts = []string{"123456789012"}
	a.profile.Regions = []string{"us-east-1"}
	for _, source := range []model.Source{model.SourceIAM, model.SourceResources} {
		page, err := a.Query(context.Background(), provider.QueryRequest{Source: source, Limit: 1})
		if err != nil || len(page.Rows) != 1 {
			t.Fatalf("query: %+v %v", page, err)
		}
		query := <-queries
		if strings.Contains(query, "service:iam") != (source == model.SourceIAM) || !strings.Contains(query, "accountid:123456789012") {
			t.Fatalf("wrong provider query: %q", query)
		}
	}
	page, err := a.NativeRead(context.Background(), provider.NativeRequest{Operation: "aws.iam.list_resources", Limit: 1})
	if err != nil || len(page.Rows) != 1 {
		t.Fatalf("native IAM read: %+v %v", page, err)
	}
	if query := <-queries; !strings.Contains(query, "service:iam") || !strings.Contains(query, "accountid:123456789012") {
		t.Fatalf("wrong native IAM query: %q", query)
	}
}
