package aws

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	cloudwatchtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
)

func TestCloudWatchPagingAndPerMetricFailures(t *testing.T) {
	a := &awsAdapter{name: "aws"}
	selector := shared.MetricSelector{Raw: "AWS/EC2::CPUUtilization", Parts: []string{"AWS/EC2", "CPUUtilization"}}
	for _, tc := range []struct {
		status                      cloudwatchtypes.StatusCode
		next                        string
		values                      []float64
		wantIncomplete, wantFailure string
	}{
		{cloudwatchtypes.StatusCodeComplete, "", []float64{2}, "", ""},
		{cloudwatchtypes.StatusCodePartialData, "more", []float64{2}, "", ""},
		{cloudwatchtypes.StatusCodePartialData, "", []float64{2}, "incomplete_metrics", ""},
		{cloudwatchtypes.StatusCodeComplete, "", []float64{2, 3}, "invalid_provider_response", ""},
		{cloudwatchtypes.StatusCodeInternalError, "", nil, "", "aws_api_error"},
		{cloudwatchtypes.StatusCodeForbidden, "", nil, "", "permission_denied"},
	} {
		result := cloudwatchtypes.MetricDataResult{Id: awsbase.String("m0"), StatusCode: tc.status, Values: tc.values}
		if len(tc.values) > 0 {
			result.Timestamps = []time.Time{shared.StableObservedTime}
		}
		out := &cloudwatch.GetMetricDataOutput{MetricDataResults: []cloudwatchtypes.MetricDataResult{result}, NextToken: awsbase.String(tc.next)}
		page, err := a.metricPage(out, map[string]shared.MetricSelector{"m0": selector}, "us-east-1", "123")
		if tc.wantFailure != "" {
			if !shared.HasProviderErrorCode(err, tc.wantFailure) {
				t.Errorf("%s: expected %s, got page %+v, err %v", tc.status, tc.wantFailure, page, err)
			}
			continue
		}
		if err != nil || len(page.Rows) != 1 || page.NextToken != tc.next ||
			(page.Incomplete != nil) != (tc.wantIncomplete != "") || page.Incomplete != nil && page.Incomplete.Code != tc.wantIncomplete {
			t.Errorf("status %s, next %q: page %+v, err %v", tc.status, tc.next, page, err)
		}
	}
}

func TestAWSSecurityGroupAllTrafficPopulatesFullPortRange(t *testing.T) {
	a := &awsAdapter{name: "aws-prod"}
	row := a.securityGroupRuleRow(ec2types.SecurityGroupRule{
		SecurityGroupRuleId: awsbase.String("sgr-all"),
		GroupId:             awsbase.String("sg-1"),
		IpProtocol:          awsbase.String("-1"),
		CidrIpv4:            awsbase.String("0.0.0.0/0"),
		IsEgress:            awsbase.Bool(false),
	}, "us-east-1", "123456789012")
	attrs := row["attributes"].(map[string]any)
	if attrs["protocol"] != "all" || attrs["port_from"] != int32(0) || attrs["port_to"] != int32(65535) || attrs["any_source_address"] != true {
		t.Fatalf("all-traffic SG rule missing full port range: %+v", attrs)
	}
}

func TestAWSS3ObjectPolicyAcceptsSingleObjectStatement(t *testing.T) {
	cfg := awsbase.Config{
		Region:      "us-east-1",
		Credentials: credentials.NewStaticCredentialsProvider("ak", "sk", ""),
		HTTPClient: awsInventoryTransport(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: 200,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::pub-bucket/*"}}`)),
				Request:    r,
			}, nil
		}),
	}
	attrs := map[string]any{"evidence": map[string]any{}}
	row := map[string]any{"id": "s3://pub-bucket/file.txt", "attributes": attrs}
	page := provider.Page{Rows: []map[string]any{row}}
	collectAWSObjectPolicy(
		context.Background(),
		provider.NativeRequest{Operation: "aws.s3.get_object_acl_evidence", RequestBudget: 5},
		&page,
		row,
		cfg,
		"arn:aws:iam::123456789012:role/test",
		"123456789012",
		"pub-bucket",
		"file.txt",
		netip.MustParseAddr("198.51.100.1"),
		true,
	)
	state := attrs["evidence"].(map[string]any)
	if attrs["policy_decision"] != "allows" || state["policy"] != "collected" {
		t.Fatalf("single-object S3 Statement failed: attrs=%+v incomplete=%v", attrs, page.Incomplete)
	}
}

func TestAWSBackupSkipsManagedEFSVault(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"BackupVaultList":[{"BackupVaultName":"aws/efs/automatic-backup-vault","BackupVaultArn":"arn:aws:backup:us-east-1:123456789012:backup-vault:aws/efs/automatic-backup-vault"}],"NextToken":"next-vault"}`)
	}))
	defer srv.Close()

	t.Setenv("AWS_ACCESS_KEY_ID", "ak")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "sk")
	t.Setenv("AWS_ENDPOINT_URL", srv.URL)

	a := newAWSAdapter("aws-backup", config.Profile{
		Provider:   model.ProviderAWS,
		Credential: config.Credential{Source: "env"},
		Scopes:     config.Scopes{Accounts: []string{"123456789012"}},
		Regions:    []string{"us-east-1"},
	})
	page, err := a.ReadDatabaseBackupPage(context.Background(), provider.DatabaseBackupRequest{
		DatabaseID: "db-1",
		ResourceID: "arn:aws:rds:us-east-1:123456789012:db:db-1",
		Scope:      "123456789012",
		Region:     "us-east-1",
		Limit:      10,
	})
	if err != nil {
		t.Fatalf("aws/efs/automatic-backup-vault aborted RDS backup scan: %v", err)
	}
	if page.NextToken == "" {
		t.Fatalf("expected NextToken to advance past EFS vault: %+v", page)
	}
}

func TestAWSS3GetBucketConfigurationEnforcesOwnerRegionAndCountsRequests(t *testing.T) {
	var ownerHeaders []string
	var bucketLoc string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "Action=GetCallerIdentity") {
			w.Header().Set("Content-Type", "text/xml")
			fmt.Fprint(w, `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Account>123456789012</Account><Arn>arn:aws:iam::123456789012:role/test</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`)
			return
		}
		ownerHeaders = append(ownerHeaders, r.Header.Get("X-Amz-Expected-Bucket-Owner"))
		w.Header().Set("Content-Type", "application/xml")
		q := r.URL.Query()
		switch {
		case q.Has("location"):
			fmt.Fprintf(w, `<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/">%s</LocationConstraint>`, bucketLoc)
		case q.Has("versioning"):
			fmt.Fprint(w, `<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`)
		case q.Has("publicAccessBlock"):
			fmt.Fprint(w, `<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls></PublicAccessBlockConfiguration>`)
		case q.Has("lifecycle"):
			w.WriteHeader(404)
			fmt.Fprint(w, `<Error><Code>NoSuchLifecycleConfiguration</Code><Message>none</Message></Error>`)
		case q.Has("acl"):
			fmt.Fprint(w, `<AccessControlPolicy><AccessControlList></AccessControlList></AccessControlPolicy>`)
		}
	}))
	defer srv.Close()

	t.Setenv("AWS_ACCESS_KEY_ID", "ak")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "sk")
	t.Setenv("AWS_ENDPOINT_URL", srv.URL)
	t.Setenv("AWS_ENDPOINT_URL_STS", srv.URL)

	a := newAWSAdapter("aws-s3", config.Profile{
		Provider:   model.ProviderAWS,
		Credential: config.Credential{Source: "env"},
		Scopes:     config.Scopes{Accounts: []string{"123456789012"}},
		Regions:    []string{"us-east-1"},
	})

	// Cross-region bucket must be rejected.
	bucketLoc = "eu-west-1"
	if _, err := a.NativeRead(context.Background(), provider.NativeRequest{
		Operation: "aws.s3.get_bucket_configuration",
		Region:    "us-east-1",
		Params:    map[string]any{"bucket_name": "wrong-region-bucket"},
	}); !shared.HasProviderErrorCode(err, "scope_not_allowed") {
		t.Fatalf("expected scope_not_allowed for cross-region bucket, got %v", err)
	}

	// Matching us-east-1 bucket (empty LocationConstraint) must pass, send ExpectedBucketOwner on all 5 calls, and count all 5 S3 calls.
	ownerHeaders = nil
	bucketLoc = ""
	page, err := a.NativeRead(context.Background(), provider.NativeRequest{
		Operation: "aws.s3.get_bucket_configuration",
		Region:    "us-east-1",
		Params:    map[string]any{"bucket_name": "good-bucket"},
	})
	if err != nil {
		t.Fatalf("good bucket failed: %v", err)
	}
	if len(ownerHeaders) != 5 {
		t.Fatalf("expected 5 S3 calls with ExpectedBucketOwner, got %d (%v)", len(ownerHeaders), ownerHeaders)
	}
	for i, h := range ownerHeaders {
		if h != "123456789012" {
			t.Fatalf("S3 call %d missing ExpectedBucketOwner: %q", i, h)
		}
	}
	if page.Requests < 5 || page.Rows[0]["attributes"].(map[string]any)["region"] != "us-east-1" {
		t.Fatalf("unexpected bucket configuration page: %+v", page)
	}
}
