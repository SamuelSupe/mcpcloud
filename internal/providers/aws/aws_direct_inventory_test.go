package aws

import (
	"context"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type awsInventoryTransport func(*http.Request) (*http.Response, error)

func (f awsInventoryTransport) Do(r *http.Request) (*http.Response, error) { return f(r) }

func TestAWSDirectInventoryNativePagination(t *testing.T) {
	cases := []struct {
		op, action, body, id string
		wantOwnerFilter      bool
	}{
		{"ec2.describe_instances", "DescribeInstances", `<reservationSet><item><ownerId>123456789012</ownerId><instancesSet><item><instanceId>i-123</instanceId></item></instancesSet></item></reservationSet><nextToken>next</nextToken>`, "i-123", true},
		{"ec2.describe_volumes", "DescribeVolumes", `<volumeSet><item><volumeId>vol-123</volumeId><size>42</size></item></volumeSet><nextToken>next</nextToken>`, "vol-123", false},
		{"ec2.describe_vpcs", "DescribeVpcs", `<vpcSet><item><vpcId>vpc-123</vpcId><ownerId>123456789012</ownerId></item></vpcSet><nextToken>next</nextToken>`, "vpc-123", true},
		{"ec2.describe_subnets", "DescribeSubnets", `<subnetSet><item><subnetId>subnet-123</subnetId><ownerId>123456789012</ownerId></item></subnetSet><nextToken>next</nextToken>`, "subnet-123", true},
		{"ec2.describe_security_groups", "DescribeSecurityGroups", `<securityGroupInfo><item><ownerId>123456789012</ownerId><groupId>sg-123</groupId></item></securityGroupInfo><nextToken>next</nextToken>`, "sg-123", true},
		{"ec2.describe_addresses", "DescribeAddresses", `<addressesSet><item><allocationId>eipalloc-123</allocationId></item></addressesSet>`, "eipalloc-123", false},
		{"ec2.describe_nat_gateways", "DescribeNatGateways", `<natGatewaySet><item><natGatewayId>nat-123</natGatewayId></item></natGatewaySet><nextToken>next</nextToken>`, "nat-123", false},
		{"rds.describe_db_instances", "DescribeDBInstances", `<DescribeDBInstancesResult><DBInstances><DBInstance><DBInstanceIdentifier>db-123</DBInstanceIdentifier><DBInstanceArn>arn:aws-cn:rds:cn-northwest-1:123456789012:db:db-123</DBInstanceArn></DBInstance></DBInstances><Marker>next</Marker></DescribeDBInstancesResult>`, "db-123", false},
		{"eks.list_clusters", "", `{"clusters":["cluster-123"],"nextToken":"next"}`, "cluster-123", false},
		{"elb.describe_load_balancers", "DescribeLoadBalancers", `<DescribeLoadBalancersResult><LoadBalancerDescriptions><member><LoadBalancerName>classic</LoadBalancerName></member></LoadBalancerDescriptions><NextMarker>next</NextMarker></DescribeLoadBalancersResult>`, "classic", false},
		{"elbv2.describe_load_balancers", "DescribeLoadBalancers", `<DescribeLoadBalancersResult><LoadBalancers><member><LoadBalancerArn>arn:aws-cn:elasticloadbalancing:cn-northwest-1:123456789012:loadbalancer/app/test/id</LoadBalancerArn></member></LoadBalancers><NextMarker>next</NextMarker></DescribeLoadBalancersResult>`, "arn:aws-cn:elasticloadbalancing:cn-northwest-1:123456789012:loadbalancer/app/test/id", false},
		{"s3.list_buckets", "", `<ListAllMyBucketsResult><Buckets><Bucket><Name>bucket-123</Name><BucketRegion>cn-northwest-1</BucketRegion></Bucket></Buckets><ContinuationToken>next</ContinuationToken></ListAllMyBucketsResult>`, "bucket-123", false},
	}
	for _, tc := range cases {
		t.Run(tc.op, func(t *testing.T) {
			calls := 0
			cfg := awsbase.Config{Region: "cn-northwest-1", Credentials: credentials.NewStaticCredentialsProvider("test", "test", ""), HTTPClient: awsInventoryTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if !strings.Contains(r.URL.Host, "cn-northwest-1") || !strings.HasSuffix(r.URL.Host, "amazonaws.com.cn") {
					t.Fatalf("wrong partition endpoint: %s", r.URL.Host)
				}
				var body []byte
				if r.Body != nil {
					body, _ = io.ReadAll(r.Body)
				}
				request := string(body) + r.URL.RawQuery
				if tc.action != "" && !strings.Contains(request, "Action="+tc.action) {
					t.Fatalf("wrong action: %s", request)
				}
				if tc.wantOwnerFilter && (!strings.Contains(request, "Filter.1.Name=owner-id") || !strings.Contains(request, "Filter.1.Value.1=123456789012")) {
					t.Fatalf("missing owner-id filter in request: %s", request)
				}
				if tc.op != "ec2.describe_addresses" && !strings.Contains(request, "previous") {
					t.Fatal("lost native input token")
				}
				if tc.op == "s3.list_buckets" && r.URL.Query().Get("bucket-region") != "cn-northwest-1" {
					t.Fatal("S3 regional filter missing")
				}
				response := tc.body
				contentType := "application/json"
				if tc.op == "s3.list_buckets" {
					contentType = "text/xml"
				}
				if tc.action != "" {
					response = "<" + tc.action + "Response>" + tc.body + "</" + tc.action + "Response>"
					contentType = "text/xml"
				}
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{contentType}}, Body: io.NopCloser(strings.NewReader(response)), Request: r}, nil
			})}
			token := "previous"
			if tc.op == "ec2.describe_addresses" {
				token = ""
			}
			a := &awsAdapter{name: "test"}
			page, err := a.fetchDirectInventory(context.Background(), cfg, provider.NativeRequest{Operation: "aws." + tc.op, PageToken: token}, cfg.Region, "123456789012", 20)
			if err != nil {
				t.Fatal(err)
			}
			if calls != 1 || len(page.Rows) != 1 || page.Rows[0]["id"] != tc.id {
				t.Fatalf("unexpected page: %+v", page)
			}
			wantNext := "next"
			if tc.op == "ec2.describe_addresses" {
				wantNext = ""
			}
			if page.NextToken != wantNext {
				t.Fatalf("lost output token: %+v", page)
			}
		})
	}
}

func TestAWSDirectInventoryVerifiesCallerAccountAndCachesSTS(t *testing.T) {
	stsAccount := "222222222222"
	stsCalls, ec2Calls := 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		text := string(body)
		w.Header().Set("Content-Type", "text/xml")
		if strings.Contains(text, "Action=GetCallerIdentity") {
			stsCalls++
			fmt.Fprintf(w, `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Account>%s</Account><Arn>arn:aws:iam::%s:role/test</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>`, stsAccount, stsAccount)
			return
		}
		if strings.Contains(text, "Action=DescribeInstances") {
			ec2Calls++
			fmt.Fprint(w, `<DescribeInstancesResponse><reservationSet><item><ownerId>123456789012</ownerId><instancesSet><item><instanceId>i-123</instanceId></item></instancesSet></item></reservationSet></DescribeInstancesResponse>`)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	t.Setenv("AWS_ACCESS_KEY_ID", "ak")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "sk")
	t.Setenv("AWS_ENDPOINT_URL", srv.URL)
	t.Setenv("AWS_ENDPOINT_URL_STS", srv.URL)

	a := newAWSAdapter("aws-prod", config.Profile{
		Provider:   model.ProviderAWS,
		Credential: config.Credential{Source: "env"},
		Scopes:     config.Scopes{Accounts: []string{"123456789012"}},
		Regions:    []string{"us-east-1"},
	})

	// RequestBudget=1 must fail closed before contacting AWS.
	if _, err := a.NativeRead(context.Background(), provider.NativeRequest{
		Operation:     "aws.ec2.describe_instances",
		Region:        "us-east-1",
		RequestBudget: 1,
	}); !shared.HasProviderErrorCode(err, "query_budget_exceeded") || stsCalls != 0 || ec2Calls != 0 {
		t.Fatalf("budget=1: err=%v stsCalls=%d ec2Calls=%d", err, stsCalls, ec2Calls)
	}

	// Wrong caller account must be rejected before calling EC2.
	if page, err := a.NativeRead(context.Background(), provider.NativeRequest{
		Operation: "aws.ec2.describe_instances",
		Region:    "us-east-1",
	}); !shared.HasProviderErrorCode(err, "scope_not_allowed") || len(page.Rows) != 0 || stsCalls != 1 || ec2Calls != 0 {
		t.Fatalf("wrong caller account: page=%+v err=%v stsCalls=%d ec2Calls=%d", page, err, stsCalls, ec2Calls)
	}

	// Matching caller account succeeds and caches STS for subsequent calls.
	stsAccount = "123456789012"
	first, err := a.NativeRead(context.Background(), provider.NativeRequest{
		Operation: "aws.ec2.describe_instances",
		Region:    "us-east-1",
	})
	if err != nil || len(first.Rows) != 1 || first.Rows[0]["id"] != "i-123" || first.Requests != 2 || stsCalls != 2 || ec2Calls != 1 {
		t.Fatalf("first matching read: page=%+v err=%v stsCalls=%d ec2Calls=%d", first, err, stsCalls, ec2Calls)
	}

	second, err := a.NativeRead(context.Background(), provider.NativeRequest{
		Operation: "aws.ec2.describe_instances",
		Region:    "us-east-1",
	})
	if err != nil || len(second.Rows) != 1 || second.Requests != 1 || stsCalls != 2 || ec2Calls != 2 {
		t.Fatalf("cached STS read: page=%+v err=%v stsCalls=%d ec2Calls=%d", second, err, stsCalls, ec2Calls)
	}
}

func TestAWSDirectInventoryRejectsCrossAccountOwnerOrARN(t *testing.T) {
	cases := []struct {
		name, op, action, body string
		params                 map[string]any
		wantNoHTTP             bool
	}{
		{
			name:   "ec2 instance wrong owner",
			op:     "aws.ec2.describe_instances",
			action: "DescribeInstances",
			body:   `<reservationSet><item><ownerId>222222222222</ownerId><instancesSet><item><instanceId>i-other</instanceId></item></instancesSet></item></reservationSet>`,
		},
		{
			name:   "ec2 instance missing owner",
			op:     "aws.ec2.describe_instances",
			action: "DescribeInstances",
			body:   `<reservationSet><item><instancesSet><item><instanceId>i-no-owner</instanceId></item></instancesSet></item></reservationSet>`,
		},
		{
			name:   "ec2 vpc wrong owner",
			op:     "aws.ec2.describe_vpcs",
			action: "DescribeVpcs",
			body:   `<vpcSet><item><vpcId>vpc-other</vpcId><ownerId>222222222222</ownerId></item></vpcSet>`,
		},
		{
			name:   "ec2 subnet shared from another owner",
			op:     "aws.ec2.describe_subnets",
			action: "DescribeSubnets",
			body:   `<subnetSet><item><subnetId>subnet-shared</subnetId><ownerId>222222222222</ownerId></item></subnetSet>`,
		},
		{
			name:   "ec2 security group wrong owner",
			op:     "aws.ec2.describe_security_groups",
			action: "DescribeSecurityGroups",
			body:   `<securityGroupInfo><item><ownerId>222222222222</ownerId><groupId>sg-other</groupId></item></securityGroupInfo>`,
		},
		{
			name:   "rds wrong account ARN",
			op:     "aws.rds.describe_db_instances",
			action: "DescribeDBInstances",
			body:   `<DescribeDBInstancesResult><DBInstances><DBInstance><DBInstanceIdentifier>db-other</DBInstanceIdentifier><DBInstanceArn>arn:aws:rds:us-east-1:222222222222:db:db-other</DBInstanceArn></DBInstance></DBInstances></DescribeDBInstancesResult>`,
		},
		{
			name:   "elbv2 load balancer wrong account ARN",
			op:     "aws.elbv2.describe_load_balancers",
			action: "DescribeLoadBalancers",
			body:   `<DescribeLoadBalancersResult><LoadBalancers><member><LoadBalancerArn>arn:aws:elasticloadbalancing:us-east-1:222222222222:loadbalancer/app/other/id</LoadBalancerArn></member></LoadBalancers></DescribeLoadBalancersResult>`,
		},
		{
			name:       "elbv2 describe_listeners rejects cross-account input ARN before HTTP",
			op:         "aws.elbv2.describe_listeners",
			params:     map[string]any{"load_balancer_arn": "arn:aws:elasticloadbalancing:us-east-1:222222222222:loadbalancer/app/other/id"},
			wantNoHTTP: true,
		},
		{
			name:       "elbv2 describe_target_health rejects cross-region input ARN before HTTP",
			op:         "aws.elbv2.describe_target_health",
			params:     map[string]any{"target_group_arn": "arn:aws:elasticloadbalancing:us-west-2:123456789012:targetgroup/tg/id"},
			wantNoHTTP: true,
		},
		{
			name: "ecs list_clusters wrong account ARN",
			op:   "aws.ecs.list_clusters",
			body: `{"clusterArns":["arn:aws:ecs:us-east-1:222222222222:cluster/other"]}`,
		},
		{
			name:       "ecs list_services rejects cross-account input cluster ARN before HTTP",
			op:         "aws.ecs.list_services",
			params:     map[string]any{"cluster_arn": "arn:aws:ecs:us-east-1:222222222222:cluster/other"},
			wantNoHTTP: true,
		},
		{
			name: "elasticache wrong account ARN",
			op:   "aws.elasticache.describe_cache_clusters",
			body: `<DescribeCacheClustersResponse><DescribeCacheClustersResult><CacheClusters><CacheCluster><CacheClusterId>cache-other</CacheClusterId><ARN>arn:aws:elasticache:us-east-1:222222222222:cluster:cache-other</ARN></CacheCluster></CacheClusters></DescribeCacheClustersResult></DescribeCacheClustersResponse>`,
		},
		{
			name:   "eks describe_nodegroup wrong account ARN",
			op:     "aws.eks.describe_nodegroup",
			params: map[string]any{"cluster_name": "cluster-a", "nodegroup_name": "ng-a"},
			body:   `{"nodegroup":{"nodegroupArn":"arn:aws:eks:us-east-1:222222222222:nodegroup/cluster-a/ng-a/id","status":"ACTIVE"}}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			httpCalls := 0
			cfg := awsbase.Config{
				Region:      "us-east-1",
				Credentials: credentials.NewStaticCredentialsProvider("test", "test", ""),
				HTTPClient: awsInventoryTransport(func(r *http.Request) (*http.Response, error) {
					httpCalls++
					response := tc.body
					contentType := "application/json"
					if tc.action != "" {
						response = "<" + tc.action + "Response>" + tc.body + "</" + tc.action + "Response>"
						contentType = "text/xml"
					} else if strings.HasPrefix(tc.body, "<") {
						contentType = "text/xml"
					}
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{contentType}}, Body: io.NopCloser(strings.NewReader(response)), Request: r}, nil
				}),
			}
			a := &awsAdapter{name: "aws-prod"}
			page, err := a.fetchDirectInventory(context.Background(), cfg, provider.NativeRequest{Operation: tc.op, Params: tc.params}, "us-east-1", "123456789012", 20)
			if !shared.HasProviderErrorCode(err, "scope_not_allowed") || len(page.Rows) != 0 {
				t.Fatalf("got page=%+v err=%v, want scope_not_allowed with 0 rows", page, err)
			}
			if tc.wantNoHTTP && httpCalls != 0 {
				t.Fatalf("made %d HTTP calls for out-of-scope input ARN, want 0", httpCalls)
			}
		})
	}
}

func TestAWSDirectInventoryRejectsInvalidRequests(t *testing.T) {
	a := &awsAdapter{profile: config.Profile{Regions: []string{"cn-northwest-1"}}}
	a.profile.Scopes.Accounts = []string{"123456789012"}
	for _, op := range awsDirectOperations() {
		for _, req := range []provider.NativeRequest{
			{Operation: op.Name, Region: "us-east-1"},
			{Operation: op.Name, Region: "cn-northwest-1", Params: map[string]any{"endpoint": "https://example.com"}},
		} {
			if _, err := a.NativeRead(context.Background(), req); err == nil {
				t.Fatalf("accepted invalid request: %+v", req)
			}
		}
	}
	for _, req := range []provider.NativeRequest{
		{Operation: "aws.ec2.describe_instances", Limit: 1},
		{Operation: "aws.rds.describe_db_instances", Limit: 19},
		{Operation: "aws.eks.list_clusters", Limit: 101},
		{Operation: "aws.ec2.describe_addresses", PageToken: "invalid"},
		{Operation: "aws.elbv2.describe_target_health", Params: map[string]any{"target_group_arn": "targetgroup-a"}, PageToken: "invalid"},
		{Operation: "aws.s3.get_bucket_configuration", Params: map[string]any{"bucket_name": "bucket-a"}, PageToken: "invalid"},
		{Operation: "aws.eks.describe_nodegroup", Params: map[string]any{"cluster_name": "cluster-a", "nodegroup_name": "nodegroup-a"}, PageToken: "invalid"},
	} {
		req.Region = "cn-northwest-1"
		if _, err := a.NativeRead(context.Background(), req); err == nil {
			t.Fatalf("accepted invalid pagination: %+v", req)
		}
	}
	for _, req := range []provider.NativeRequest{
		{Operation: "aws.elbv2.describe_listeners"},
		{Operation: "aws.elbv2.describe_target_health"},
		{Operation: "aws.s3.get_bucket_configuration"},
		{Operation: "aws.ecs.list_services"},
		{Operation: "aws.ecs.list_tasks"},
		{Operation: "aws.eks.list_nodegroups"},
		{Operation: "aws.eks.describe_nodegroup", Params: map[string]any{"cluster_name": "cluster-a"}},
	} {
		req.Region = "cn-northwest-1"
		if _, err := a.NativeRead(context.Background(), req); !shared.HasProviderErrorCode(err, "missing_parameter") {
			t.Fatalf("accepted or misclassified missing identifier: request=%+v error=%v", req, err)
		}
	}
}
