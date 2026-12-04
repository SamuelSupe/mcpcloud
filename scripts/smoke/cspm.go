package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
)

func cliCSPMSmoke(dir string, run func(...string) *exec.Cmd) error {
	const account = "123456789012"
	const ec2 = "arn:aws:ec2:us-east-1:" + account + ":"
	const eks = "arn:aws:eks:us-east-1:" + account + ":cluster/secure"
	const database = "arn:aws:rds:us-east-1:" + account + ":db:db-one"
	const dbCluster = "arn:aws:rds:us-east-1:" + account + ":cluster:db-cluster"
	const key = "arn:aws:kms:us-east-1:" + account + ":key/test-key"
	const point = "arn:aws:backup:us-east-1:" + account + ":recovery-point:latest"
	const trail = "arn:aws:cloudtrail:us-east-1:" + account + ":trail/audit"
	const orgTrail = "arn:aws:cloudtrail:us-west-2:210987654321:trail/org-audit"
	const role = "arn:aws:iam::" + account + ":role/platform/ReadOnly"
	var denyKey, denyTrailStatus, includeAuditFixture, restartPending, routingFixture, routeStateMissing, wrongACLOwner atomic.Bool
	const pathLB = "arn:aws:elasticloadbalancing:us-east-1:" + account + ":loadbalancer/app/path/123"
	const pathListener = "arn:aws:elasticloadbalancing:us-east-1:" + account + ":listener/app/path/123/"
	var includeOrgTrail, denyListener atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.Header.Get("X-Amz-Target")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/Search":
			rows := []map[string]string{}
			for _, item := range []struct{ arn, service, native string }{{ec2 + "volume/vol-owned", "ec2", "ec2:volume"}, {"arn:aws:ec2:us-east-1::snapshot/snap-owned", "ec2", "ec2:snapshot"}, {eks, "eks", "eks:cluster"}, {dbCluster, "rds", "rds:cluster"}} {
				rows = append(rows, map[string]string{"Arn": item.arn, "Service": item.service, "ResourceType": item.native, "Region": "us-east-1", "OwningAccountId": account})
			}
			if includeAuditFixture.Load() {
				rows = append(rows,
					map[string]string{"Arn": trail, "Service": "cloudtrail", "ResourceType": "cloudtrail:trail", "Region": "us-east-1", "OwningAccountId": account},
					map[string]string{"Arn": role, "Service": "iam", "ResourceType": "iam:role", "Region": "global", "OwningAccountId": account},
					map[string]string{"Arn": database, "Service": "rds", "ResourceType": "rds:db", "Region": "us-east-1", "OwningAccountId": account})
			}
			if routingFixture.Load() {
				rows = append(rows,
					map[string]string{"Arn": ec2 + "network-interface/eni-demo", "Service": "ec2", "ResourceType": "ec2:network-interface", "Region": "us-east-1", "OwningAccountId": account},
					map[string]string{"Arn": ec2 + "subnet/subnet-demo", "Service": "ec2", "ResourceType": "ec2:subnet", "Region": "us-east-1", "OwningAccountId": account})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"Resources": rows, "Count": map[string]any{"Complete": true, "TotalResources": len(rows)}})
		case r.URL.Path == "/clusters/secure":
			fmt.Fprintf(w, `{"cluster":{"arn":%q,"name":"secure","version":"1.28","resourcesVpcConfig":{"endpointPublicAccess":false,"endpointPrivateAccess":true,"publicAccessCidrs":["192.0.2.0/24"]},"logging":{"clusterLogging":[{"enabled":true,"types":["audit"]}]}}}`, eks)
		case strings.HasSuffix(target, ".DescribeKey"):
			if denyKey.Load() {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"__type":"AccessDeniedException","message":"private-diagnostic"}`)
				return
			}
			fmt.Fprintf(w, `{"KeyMetadata":{"Arn":%q,"KeyManager":"CUSTOMER"}}`, key)
		case strings.TrimRight(r.URL.Path, "/") == "/backup-vaults":
			fmt.Fprintf(w, `{"BackupVaultList":[{"BackupVaultName":"vault-one","BackupVaultArn":"arn:aws:backup:us-east-1:%s:backup-vault:vault-one"}]}`, account)
		case strings.TrimRight(r.URL.Path, "/") == "/backup-vaults/vault-one/recovery-points":
			if r.URL.Query().Get("resourceArn") != database || r.URL.Query().Get("backupVaultAccountId") != account {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if r.URL.Query().Get("nextToken") == "" {
				fmt.Fprintf(w, `{"RecoveryPoints":[{"RecoveryPointArn":%q,"ResourceArn":%q,"Status":"COMPLETED","CompletionDate":1793664000}],"NextToken":"second"}`, point, database)
				return
			}
			fmt.Fprintf(w, `{"RecoveryPoints":[{"RecoveryPointArn":%q,"ResourceArn":%q,"Status":"COMPLETED","CompletionDate":1793750400}]}`, point+"-newer", database)
		case strings.HasSuffix(target, ".GetTrail"):
			fmt.Fprintf(w, `{"Trail":{"TrailARN":%q,"Name":"audit","HomeRegion":"us-east-1","IsMultiRegionTrail":true,"S3BucketName":"audit-bucket"}}`, trail)
		case strings.HasSuffix(target, ".DescribeTrails"):
			if includeOrgTrail.Load() {
				var input struct{ IncludeShadowTrails bool }
				if err := json.NewDecoder(r.Body).Decode(&input); err != nil || !input.IncludeShadowTrails {
					http.Error(w, "missing shadow trail option", http.StatusBadRequest)
					return
				}
				fmt.Fprintf(w, `{"trailList":[{"TrailARN":%q,"Name":"audit","HomeRegion":"us-east-1"},{"TrailARN":%q,"Name":"org-audit","HomeRegion":"us-west-2","IsOrganizationTrail":true},{"TrailARN":"arn:aws:cloudtrail:us-east-1:210987654321:trail/unrelated","Name":"unrelated","HomeRegion":"us-east-1","IsOrganizationTrail":false}]}`, trail, orgTrail)
				return
			}
			fmt.Fprintf(w, `{"trailList":[{"TrailARN":%q,"Name":"audit","HomeRegion":"us-east-1","IsMultiRegionTrail":true,"S3BucketName":"audit-bucket"}]}`, trail)
		case strings.HasSuffix(target, ".GetTrailStatus"):
			if includeOrgTrail.Load() {
				var input struct{ Name string }
				if err := json.NewDecoder(r.Body).Decode(&input); err != nil || input.Name != trail {
					http.Error(w, "unexpected delivery status scope", http.StatusBadRequest)
					return
				}
			}
			if denyTrailStatus.Load() {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"__type":"AccessDeniedException","message":"private-diagnostic"}`)
				return
			}
			fmt.Fprint(w, `{"IsLogging":false,"LatestDeliveryError":"private-diagnostic"}`)
		case strings.HasSuffix(target, ".GetEventSelectors"):
			fmt.Fprintf(w, `{"TrailARN":%q,"EventSelectors":[{"IncludeManagementEvents":true,"ReadWriteType":"All"}]}`, trail)
		default:
			if err := r.ParseForm(); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "text/xml")
			switch r.Form.Get("Action") {
			case "DescribeNetworkInsightsAnalyses":
				fmt.Fprintf(w, `<DescribeNetworkInsightsAnalysesResponse><networkInsightsAnalysisSet><item><networkInsightsAnalysisId>nia-stored</networkInsightsAnalysisId><networkInsightsAnalysisArn>%snetwork-insights-analysis/nia-stored</networkInsightsAnalysisArn><status>succeeded</status><startDate>2026-11-04T00:00:00Z</startDate><networkPathFound>true</networkPathFound><forwardPathComponentSet><item><sequenceNumber>1</sequenceNumber><component><arn>%snetwork-interface/eni-demo</arn></component><elasticLoadBalancerListener><arn>%sfirst</arn></elasticLoadBalancerListener></item></forwardPathComponentSet><returnPathComponentSet><item><sequenceNumber>1</sequenceNumber><component><arn>arn:aws:ec2:us-east-1:999999999999:route-table/rtb-private</arn></component></item><item><sequenceNumber>2</sequenceNumber><component><arn>%sroute-table/rtb-demo</arn></component><routeTableRoute><destinationCidr>0.0.0.0/0</destinationCidr><state>active</state></routeTableRoute></item></returnPathComponentSet></item></networkInsightsAnalysisSet></DescribeNetworkInsightsAnalysesResponse>`, ec2, ec2, pathListener, ec2)
			case "DescribeLoadBalancers":
				if r.Form.Get("LoadBalancerArns.member.1") != pathLB {
					http.Error(w, "unexpected load balancer scope", 400)
					return
				}
				fmt.Fprintf(w, `<DescribeLoadBalancersResponse><DescribeLoadBalancersResult><LoadBalancers><member><LoadBalancerArn>%s</LoadBalancerArn><State><Code>active</Code></State><Scheme>internet-facing</Scheme><Type>application</Type></member></LoadBalancers></DescribeLoadBalancersResult></DescribeLoadBalancersResponse>`, pathLB)
			case "DescribeListeners":
				if r.Form.Get("LoadBalancerArn") != pathLB {
					http.Error(w, "unexpected listener scope", 400)
					return
				}
				port, listener, marker := 80, "first", "<NextMarker>next</NextMarker>"
				if token := r.Form.Get("Marker"); token != "" {
					if token != "next" {
						http.Error(w, "invalid cursor", 400)
						return
					}
					if denyListener.Load() {
						w.WriteHeader(403)
						fmt.Fprint(w, `<ErrorResponse><Error><Code>AccessDenied</Code><Message>denied</Message></Error></ErrorResponse>`)
						return
					}
					port, listener, marker = 443, "second", ""
				}
				fmt.Fprintf(w, `<DescribeListenersResponse><DescribeListenersResult><Listeners><member><LoadBalancerArn>%s</LoadBalancerArn><ListenerArn>%s%s</ListenerArn><Port>%d</Port><Protocol>TCP</Protocol></member></Listeners>%s</DescribeListenersResult></DescribeListenersResponse>`, pathLB, pathListener, listener, port, marker)
			case "GetCallerIdentity":
				fmt.Fprintf(w, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>%s</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`, account)
			case "DescribeNetworkInterfaces":
				if r.Form.Get("NetworkInterfaceId.1") != "eni-demo" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				fmt.Fprintf(w, `<DescribeNetworkInterfacesResponse><networkInterfaceSet><item><networkInterfaceId>eni-demo</networkInterfaceId><ownerId>%s</ownerId><subnetId>subnet-test</subnetId><vpcId>vpc-test</vpcId><association><publicIp>192.0.2.123</publicIp></association><groupSet><item><groupId>sg-demo</groupId></item></groupSet></item></networkInterfaceSet></DescribeNetworkInterfacesResponse>`, account)
			case "DescribeRouteTables":
				if r.Form.Get("RouteTableId.1") == "rtb-demo" {
					fmt.Fprintf(w, `<DescribeRouteTablesResponse><routeTableSet><item><routeTableId>rtb-demo</routeTableId><ownerId>%s</ownerId><routeSet><item><destinationCidrBlock>0.0.0.0/0</destinationCidrBlock><gatewayId>igw-example</gatewayId><state>blackhole</state></item></routeSet></item></routeTableSet></DescribeRouteTablesResponse>`, account)
					return
				}
				if r.Form.Get("Filter.2.Name") == "association.subnet-id" && r.Form.Get("Filter.2.Value.1") == "subnet-test" {
					fmt.Fprint(w, `<DescribeRouteTablesResponse><routeTableSet/></DescribeRouteTablesResponse>`)
					return
				}
				if r.Form.Get("Filter.2.Name") == "association.main" && r.Form.Get("Filter.2.Value.1") == "true" {
					state := "<state>active</state>"
					if routeStateMissing.Load() {
						state = ""
					}
					fmt.Fprintf(w, `<DescribeRouteTablesResponse><routeTableSet><item><routeTableId>rtb-main</routeTableId><ownerId>%s</ownerId><vpcId>vpc-test</vpcId><associationSet><item><main>true</main></item></associationSet><routeSet><item><destinationCidrBlock>0.0.0.0/0</destinationCidrBlock><gatewayId>igw-test</gatewayId>%s</item></routeSet></item></routeTableSet></DescribeRouteTablesResponse>`, account, state)
					return
				}
				if r.Form.Get("Filter.1.Value.1") != "vpc-test" || r.Form.Get("Filter.2.Value.1") != account {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if r.Form.Get("NextToken") == "" {
					fmt.Fprint(w, `<DescribeRouteTablesResponse><routeTableSet/><nextToken>next-route</nextToken></DescribeRouteTablesResponse>`)
				} else {
					fmt.Fprintf(w, `<DescribeRouteTablesResponse><routeTableSet><item><routeTableId>rtb-test</routeTableId><vpcId>vpc-test</vpcId><ownerId>%s</ownerId><associationSet><item><main>true</main></item></associationSet><routeSet><item><destinationCidrBlock>0.0.0.0/0</destinationCidrBlock><gatewayId>igw-test</gatewayId><state>active</state></item></routeSet></item></routeTableSet></DescribeRouteTablesResponse>`, account)
				}
			case "DescribeVolumes":
				fmt.Fprintf(w, `<DescribeVolumesResponse><volumeSet><item><volumeId>vol-owned</volumeId><encrypted>true</encrypted><kmsKeyId>%s</kmsKeyId><attachmentSet><item><instanceId>i-demo</instanceId></item></attachmentSet></item></volumeSet></DescribeVolumesResponse>`, key)
			case "DescribeSnapshots":
				fmt.Fprintf(w, `<DescribeSnapshotsResponse><snapshotSet><item><snapshotId>snap-owned</snapshotId><ownerId>%s</ownerId><volumeId>vol-owned</volumeId><encrypted>false</encrypted></item></snapshotSet></DescribeSnapshotsResponse>`, account)
			case "DescribeNetworkAcls":
				if r.Form.Get("Filter.1.Name") != "association.subnet-id" || r.Form.Get("Filter.1.Value.1") != "subnet-demo" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				owner := account
				if wrongACLOwner.Load() {
					owner = "999999999999"
				}
				fmt.Fprintf(w, `<DescribeNetworkAclsResponse><networkAclSet><item><networkAclId>acl-demo</networkAclId><vpcId>vpc-test</vpcId><ownerId>%s</ownerId><associationSet><item><networkAclId>acl-demo</networkAclId><subnetId>subnet-demo</subnetId></item></associationSet><entrySet><item><ruleNumber>200</ruleNumber><protocol>-1</protocol><ruleAction>deny</ruleAction><egress>false</egress><ipv6CidrBlock>::/0</ipv6CidrBlock></item><item><ruleNumber>100</ruleNumber><protocol>6</protocol><ruleAction>allow</ruleAction><egress>false</egress><cidrBlock>192.0.2.0/24</cidrBlock><portRange><from>443</from><to>443</to></portRange></item><item><ruleNumber>120</ruleNumber><protocol>-1</protocol><ruleAction>allow</ruleAction><egress>true</egress><cidrBlock>0.0.0.0/0</cidrBlock></item></entrySet></item></networkAclSet></DescribeNetworkAclsResponse>`, owner)
			case "DescribeDBClusters":
				member := "in-sync"
				if restartPending.Load() {
					member = "pending-reboot"
				}
				fmt.Fprintf(w, `<DescribeDBClustersResponse><DescribeDBClustersResult><DBClusters><DBCluster><DBClusterArn>%s</DBClusterArn><DBClusterIdentifier>db-cluster</DBClusterIdentifier><Engine>aurora-postgresql</Engine><DBClusterParameterGroup>cluster-tls-config</DBClusterParameterGroup><DBClusterMembers><DBClusterMember><DBInstanceIdentifier>writer</DBInstanceIdentifier><DBClusterParameterGroupStatus>in-sync</DBClusterParameterGroupStatus></DBClusterMember><DBClusterMember><DBInstanceIdentifier>reader</DBInstanceIdentifier><DBClusterParameterGroupStatus>%s</DBClusterParameterGroupStatus></DBClusterMember></DBClusterMembers><BackupRetentionPeriod>14</BackupRetentionPeriod></DBCluster></DBClusters></DescribeDBClustersResult></DescribeDBClustersResponse>`, dbCluster, member)
			case "DescribeDBClusterParameters":
				if r.Form.Get("DBClusterParameterGroupName") != "cluster-tls-config" || !strings.Contains(r.Form.Encode(), "rds.force_ssl") {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				fmt.Fprint(w, `<DescribeDBClusterParametersResponse><DescribeDBClusterParametersResult><Parameters><Parameter><ParameterName>rds.force_ssl</ParameterName><ParameterValue>1</ParameterValue></Parameter></Parameters></DescribeDBClusterParametersResult></DescribeDBClusterParametersResponse>`)
			case "DescribeDBInstances":
				status := "in-sync"
				if restartPending.Load() {
					status = "pending-reboot"
				}
				fmt.Fprintf(w, `<DescribeDBInstancesResponse><DescribeDBInstancesResult><DBInstances><DBInstance><DBInstanceArn>%s</DBInstanceArn><DBInstanceIdentifier>db-one</DBInstanceIdentifier><Engine>postgres</Engine><DBParameterGroups><DBParameterGroup><DBParameterGroupName>tls-config</DBParameterGroupName><ParameterApplyStatus>%s</ParameterApplyStatus></DBParameterGroup></DBParameterGroups><VpcSecurityGroups><VpcSecurityGroupMembership><VpcSecurityGroupId>sg-db</VpcSecurityGroupId></VpcSecurityGroupMembership></VpcSecurityGroups></DBInstance></DBInstances></DescribeDBInstancesResult></DescribeDBInstancesResponse>`, database, status)
			case "DescribeDBParameters":
				if r.Form.Get("DBParameterGroupName") != "tls-config" || !strings.Contains(r.Form.Encode(), "rds.force_ssl") {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				fmt.Fprint(w, `<DescribeDBParametersResponse><DescribeDBParametersResult><Parameters><Parameter><ParameterName>rds.force_ssl</ParameterName><ParameterValue>1</ParameterValue></Parameter></Parameters></DescribeDBParametersResult></DescribeDBParametersResponse>`)
			case "DescribeEvents":
				fmt.Fprintf(w, `<DescribeEventsResponse><DescribeEventsResult><Events><Event><SourceIdentifier>db-one</SourceIdentifier><SourceType>db-instance</SourceType><SourceArn>%s</SourceArn><Date>2026-11-04T00:00:00Z</Date><Message>Finished DB Instance backup</Message></Event><Event><SourceIdentifier>db-one</SourceIdentifier><SourceType>db-instance</SourceType><SourceArn>%s</SourceArn><Date>2026-11-05T00:00:00Z</Date><Message>Backing up DB instance</Message></Event></Events></DescribeEventsResult></DescribeEventsResponse>`, database, database)
			case "GetRole":
				if r.Form.Get("RoleName") != "ReadOnly" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				fmt.Fprintf(w, `<GetRoleResponse><GetRoleResult><Role><RoleName>ReadOnly</RoleName><Arn>%s</Arn><AssumeRolePolicyDocument>{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Principal":{"Service":"ec2.amazonaws.com"}}]}</AssumeRolePolicyDocument></Role></GetRoleResult></GetRoleResponse>`, role)
			case "SimulatePrincipalPolicy":
				if r.Form.Get("PolicySourceArn") != role || r.Form.Get("ActionNames.member.1") != "rds:DescribeDBInstances" || r.Form.Get("ResourceArns.member.1") != database {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				missing := "<MissingContextValues><member>aws:SecureTransport</member></MissingContextValues>"
				if r.Form.Has("ContextEntries.member.1.ContextKeyName") {
					if r.Form.Get("ContextEntries.member.1.ContextKeyName") != "aws:SourceIp" || r.Form.Get("ContextEntries.member.1.ContextKeyType") != "ip" || r.Form.Get("ContextEntries.member.1.ContextKeyValues.member.1") != "192.0.2.2" ||
						r.Form.Get("ContextEntries.member.2.ContextKeyValues.member.1") != "true" || r.Form.Get("ContextEntries.member.3.ContextKeyValues.member.1") != "2026-12-03T00:00:00Z" {
						http.Error(w, "incorrect context", 400)
						return
					}
					missing = ""
				}
				fmt.Fprintf(w, `<SimulatePrincipalPolicyResponse><SimulatePrincipalPolicyResult><IsTruncated>false</IsTruncated><EvaluationResults><member><EvalActionName>rds:DescribeDBInstances</EvalActionName><EvalResourceName>%s</EvalResourceName><EvalDecision>allowed</EvalDecision>%s</member></EvaluationResults></SimulatePrincipalPolicyResult></SimulatePrincipalPolicyResponse>`, database, missing)
			case "GetCredentialReport":
				csv := "user,arn,mfa_active,access_key_1_active,access_key_2_active\nfixture,arn:aws:iam::" + account + ":user/fixture,false,true,false\n"
				fmt.Fprintf(w, `<GetCredentialReportResponse><GetCredentialReportResult><Content>%s</Content><GeneratedTime>2026-11-04T00:00:00Z</GeneratedTime><ReportFormat>text/csv</ReportFormat></GetCredentialReportResult></GetCredentialReportResponse>`, base64.StdEncoding.EncodeToString([]byte(csv)))
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		}
	}))
	defer server.Close()
	path := filepath.Join(dir, "cspm-smoke.yaml")
	if err := os.WriteFile(path, []byte(`profiles:
  aws-cspm:
    provider: aws
    credential: {source: env}
    scopes: {accounts: ["123456789012"]}
    regions: [us-east-1]
    services: [compute, kubernetes, database, iam, logging, network]
`), 0600); err != nil {
		return err
	}
	type result struct {
		Status     string
		NextCursor string `json:"next_cursor"`
		Rows       []map[string]any
		Errors     []struct{ Code string }
		Error      *struct{ Code string }
	}
	read := func(exit int, command string, args ...string) (result, error) {
		cmd := run(append([]string{command, "--config", path}, args...)...)
		cmd.Env = append(cmd.Env, "AWS_ACCESS_KEY_ID=fixture", "AWS_SECRET_ACCESS_KEY=fixture", "AWS_ENDPOINT_URL="+server.URL)
		out, err := cmd.Output()
		var got result
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != exit || json.Unmarshal(out, &got) != nil || strings.Contains(string(out), "private-diagnostic") || strings.Contains(string(out), key) {
			return got, fmt.Errorf("AWS CSPM %s: %v: %s", command, err, out)
		}
		return got, nil
	}
	const query = `resources | include posture | sort kind asc | fields kind, attributes.encrypted, attributes.encryption_key_manager, attributes.evidence.encryption_key_manager, attributes.posture.public_endpoint_enabled, attributes.posture.backup_retention_days, attributes.posture.secrets_encryption_key_manager`
	got, err := read(0, "query", query)
	if err != nil || got.Status != "ok" || len(got.Rows) != 4 || got.Rows[0]["attributes.posture.public_endpoint_enabled"] != false || got.Rows[0]["attributes.posture.secrets_encryption_key_manager"] != "platform" || got.Rows[1]["attributes.posture.backup_retention_days"] != float64(14) || got.Rows[2]["attributes.encryption_key_manager"] != "customer" || got.Rows[3]["attributes.evidence.encryption_key_manager"] != "not_applicable" {
		return fmt.Errorf("unexpected resource posture results: %+v (%v)", got, err)
	}
	denyKey.Store(true)
	got, err = read(1, "query", query)
	if err != nil || got.Status != "partial" || len(got.Rows) != 4 || len(got.Errors) != 1 || got.Errors[0].Code != "permission_denied" || got.Rows[2]["attributes.encrypted"] != true {
		return fmt.Errorf("encryption evidence was lost on KMS denial: %+v (%v)", got, err)
	}
	got, err = read(0, "query", `database_posture | include backups | fields attributes.posture.last_successful_backup_at, attributes.evidence.backup_history_scope`)
	if err != nil || len(got.Rows) != 1 || got.Rows[0]["attributes.posture.last_successful_backup_at"] != "2026-11-04T00:00:00Z" || got.Rows[0]["attributes.evidence.backup_history_scope"] != "aws_backup_recovery_points" {
		return fmt.Errorf("unexpected AWS Backup completion evidence: %+v (%v)", got, err)
	}
	got, err = read(0, "native-read", "--profile", "aws-cspm", "--operation", "aws.rds.list_database_backup_completion_events", "--params", `{"db_instance_identifier":"db-one"}`)
	if err != nil || len(got.Rows) != 1 || got.Rows[0]["id"] != database+"/2026-11-04T00:00:00Z" {
		return fmt.Errorf("unexpected RDS backup completion events: %+v (%v)", got, err)
	}
	got, err = read(0, "native-read", "--profile", "aws-cspm", "--operation", "aws.iam.get_credential_report")
	if err != nil || len(got.Rows) != 1 || got.Rows[0]["name"] != "fixture" {
		return fmt.Errorf("unexpected IAM credential evidence: %+v (%v)", got, err)
	}
	simulation := fmt.Sprintf(`{"principal_arn":%q,"action":"rds:DescribeDBInstances","resource_arn":%q}`, role, database)
	got, err = read(0, "native-read", "--profile", "aws-cspm", "--operation", "aws.iam.simulate_principal_policy", "--params", simulation)
	if err != nil || len(got.Rows) != 1 || got.Rows[0]["attributes"].(map[string]any)["simulation_decision"] != "unknown" {
		return fmt.Errorf("IAM simulation treated a missing condition as known access: %+v (%v)", got, err)
	}
	withContext := strings.TrimSuffix(simulation, "}") + `,"source_ip":"192.0.2.2","transport":"https","at_time":"2026-12-03T08:00:00+08:00"}`
	got, err = read(0, "native-read", "--profile", "aws-cspm", "--operation", "aws.iam.simulate_principal_policy", "--params", withContext)
	if err != nil || len(got.Rows) != 1 || got.Rows[0]["attributes"].(map[string]any)["simulation_decision"] != "allowed" {
		return fmt.Errorf("simulation did not apply typed condition values: %+v (%v)", got, err)
	}
	const auditQuery = `audit_posture | fields id, attributes.posture.logging_enabled, attributes.evidence.delivery_status`
	got, err = read(0, "query", auditQuery)
	if err != nil || len(got.Rows) != 1 || got.Rows[0]["id"] != trail || got.Rows[0]["attributes.posture.logging_enabled"] != false || got.Rows[0]["attributes.evidence.delivery_status"] != "collected" {
		return fmt.Errorf("unexpected audit posture batch: %+v (%v)", got, err)
	}
	denyTrailStatus.Store(true)
	got, err = read(1, "query", auditQuery)
	denyTrailStatus.Store(false)
	if err != nil || got.Status != "partial" || len(got.Rows) != 1 || got.Rows[0]["id"] != trail || got.Rows[0]["attributes.posture.logging_enabled"] != nil ||
		got.Rows[0]["attributes.evidence.delivery_status"] != "permission_denied" || len(got.Errors) != 1 || got.Errors[0].Code != "permission_denied" {
		return fmt.Errorf("audit posture did not retain configuration on delivery status denial: %+v (%v)", got, err)
	}
	includeOrgTrail.Store(true)
	got, err = read(0, "query", `audit_posture | where attributes.posture.configuration_visibility == "organization_shadow" | fields id, scope, region, attributes.posture.home_region, attributes.evidence.inherited_configuration, attributes.evidence.delivery_status`)
	includeOrgTrail.Store(false)
	if err != nil || got.Status != "ok" || len(got.Rows) != 1 || got.Rows[0]["id"] != orgTrail || got.Rows[0]["region"] != "us-east-1" ||
		got.Rows[0]["scope"].(map[string]any)["account_id"] != account || got.Rows[0]["attributes.posture.home_region"] != "us-west-2" ||
		got.Rows[0]["attributes.evidence.inherited_configuration"] != "collected" || got.Rows[0]["attributes.evidence.delivery_status"] != "not_collected" {
		return fmt.Errorf("organization audit configuration did not stay in the member observation scope: %+v (%v)", got, err)
	}
	checks = append(checks, "standalone AWS organization trail visibility and owned-only delivery status reads")
	checks = append(checks, "standalone audit_posture, retained configuration on denial and scoped IAM simulation with unresolved context")
	got, err = read(0, "native-read", "--profile", "aws-cspm", "--operation", "aws.ec2.get_network_insights_analysis_evidence", "--params", `{"analysis_id":"nia-stored"}`)
	if err != nil || len(got.Rows) != 1 {
		return fmt.Errorf("unexpected Reachability Analyzer result: %+v (%v)", got, err)
	}
	reachability := got.Rows[0]["attributes"].(map[string]any)
	returnPath, _ := reachability["return_path"].([]any)
	if len(returnPath) != 1 || returnPath[0].(map[string]any)["resource_arn"] != ec2+"route-table/rtb-demo" ||
		reachability["return_path_component_count"] != float64(2) {
		return fmt.Errorf("stored reachability did not project the in-scope return path: %+v", reachability)
	}
	if reachability["configuration_path_found"] != true || reachability["analysis_started_at"] != "2026-11-04T00:00:00Z" || reachability["evidence"].(map[string]any)["current_reachability"] != "not_collected" {
		return fmt.Errorf("stored reachability was interpreted as current: %+v", reachability)
	}
	got, err = read(0, "native-read", "--profile", "aws-cspm", "--operation", "aws.ec2.get_network_insights_analysis_evidence", "--params", `{"analysis_id":"nia-stored","return_route_table_id":"rtb-demo"}`)
	if err != nil || len(got.Rows) != 1 {
		return fmt.Errorf("return route read: %+v (%v)", got, err)
	}
	current := got.Rows[0]["attributes"].(map[string]any)
	routes, _ := current["current_return_routes"].([]any)
	if len(routes) != 1 || !strings.Contains(fmt.Sprint(routes), "blackhole") || current["evidence"].(map[string]any)["current_reachability"] != "not_collected" {
		return fmt.Errorf("missing current return route state: %+v", current)
	}
	got, err = read(1, "native-read", "--profile", "aws-cspm", "--operation", "aws.ec2.get_network_insights_analysis_evidence", "--params", `{"analysis_id":"nia-stored","return_route_table_id":"rtb-private"}`)
	if err != nil || len(got.Rows) != 0 || got.Error == nil || got.Error.Code != "scope_not_allowed" {
		return fmt.Errorf("outside return table: %+v (%v)", got, err)
	}
	pathParams := fmt.Sprintf(`{"analysis_id":"nia-stored","load_balancer_arn":%q}`, pathLB)
	for _, code := range []int{0, 1} {
		denyListener.Store(code == 1)
		got, err = read(code, "native-read", "--profile", "aws-cspm", "--operation", "aws.ec2.get_network_insights_analysis_evidence", "--params", pathParams)
		if err != nil || len(got.Rows) != 1 {
			return fmt.Errorf("load balancer verification: %+v (%v)", got, err)
		}
		a := got.Rows[0]["attributes"].(map[string]any)
		lb, ok := a["current_load_balancer"].(map[string]any)
		if !ok || lb["scheme"] != "internet-facing" || lb["state"] != "active" || a["evidence"].(map[string]any)["current_reachability"] != "not_collected" {
			return fmt.Errorf("incorrect current load balancer evidence: %+v", a)
		}
		switch code {
		case 0:
			ls, _ := a["current_load_balancer_listeners"].([]any)
			if len(ls) != 2 || ls[1].(map[string]any)["port"] != float64(443) {
				return fmt.Errorf("lost listener page: %+v", a)
			}
		case 1:
			ls, _ := a["observed_load_balancer_listeners"].([]any)
			if len(ls) != 1 || a["current_load_balancer_listeners"] != nil || a["evidence"].(map[string]any)["current_load_balancer_listeners"] != "permission_denied" {
				return fmt.Errorf("incorrect partial listener evidence: %+v", a)
			}
		}
	}
	outside := strings.Replace(pathParams, "/path/", "/outside/", 1)
	got, err = read(1, "native-read", "--profile", "aws-cspm", "--operation", "aws.ec2.get_network_insights_analysis_evidence", "--params", outside)
	if err != nil || len(got.Rows) != 0 || got.Status != "failed" {
		return fmt.Errorf("unrelated path load balancer accepted: %+v (%v)", got, err)
	}
	checks = append(checks, "standalone stored AWS path analysis, current return route state, listener pagination, denial and unrelated target rejection")
	got, err = read(0, "native-read", "--profile", "aws-cspm", "--operation", "aws.cloudtrail.get_trail_evidence", "--params", `{"trail_arn":"`+trail+`"}`)
	if err != nil || len(got.Rows) != 1 || got.Rows[0]["id"] != trail {
		return fmt.Errorf("unexpected CloudTrail audit evidence: %+v (%v)", got, err)
	}
	routeArgs := []string{"--profile", "aws-cspm", "--operation", "aws.ec2.describe_route_tables"}
	got, err = read(0, "native-read", append(routeArgs, "--params", `{"vpc_id":"vpc-test"}`)...)
	if err != nil || got.NextCursor == "" || len(got.Rows) != 0 {
		return fmt.Errorf("unexpected AWS route table first page: %+v (%v)", got, err)
	}
	token := got.NextCursor
	got, err = read(0, "native-read", append(routeArgs, "--params", `{"vpc_id":"vpc-test"}`, "--cursor", token)...)
	if err != nil || len(got.Rows) != 1 || got.Rows[0]["id"] != "rtb-test" || got.NextCursor != "" {
		return fmt.Errorf("unexpected AWS route table continuation: %+v (%v)", got, err)
	}
	got, err = read(1, "native-read", append(routeArgs, "--params", `{"vpc_id":"vpc-other"}`, "--cursor", token)...)
	if err != nil || got.Status != "failed" {
		return fmt.Errorf("AWS route cursor allowed a different VPC: %+v (%v)", got, err)
	}
	checks = append(checks, "standalone scoped AWS route table evidence and VPC-bound cursor")
	includeAuditFixture.Store(true)
	denyKey.Store(false)
	got, err = read(0, "query", `resources | include posture | where kind == "log_group" | fields id, attributes.posture.logging_enabled, attributes.evidence.posture.logging_enabled`)
	if err != nil || len(got.Rows) != 1 || got.Rows[0]["id"] != trail || got.Rows[0]["attributes.posture.logging_enabled"] != false || got.Rows[0]["attributes.evidence.posture.logging_enabled"] != "collected" {
		return fmt.Errorf("unexpected AWS audit DSL evidence: %+v (%v)", got, err)
	}
	got, err = read(0, "query", `iam | include posture | where kind == "role" | fields id, attributes.trust_statements, attributes.evidence.trust_statements`)
	if err != nil || len(got.Rows) != 1 || got.Rows[0]["id"] != role || got.Rows[0]["attributes.evidence.trust_statements"] != "collected" {
		return fmt.Errorf("unexpected AWS IAM DSL evidence: %+v (%v)", got, err)
	}
	for _, pending := range []bool{false, true} {
		restartPending.Store(pending)
		for _, id := range []string{database, dbCluster} {
			query := `resources | include posture | where id == "` + id + `" | fields attributes.posture.transport_encryption_configured_required, attributes.posture.transport_encryption_required, attributes.evidence.posture.transport_encryption_required`
			got, err = read(0, "query", query)
			if err != nil || len(got.Rows) != 1 || got.Rows[0]["attributes.posture.transport_encryption_configured_required"] != true {
				return fmt.Errorf("unexpected AWS RDS TLS configuration for %s: %+v (%v)", id, got, err)
			}
			effective := got.Rows[0]["attributes.posture.transport_encryption_required"]
			if (!pending && effective != true) || (pending && (effective != nil || got.Rows[0]["attributes.evidence.posture.transport_encryption_required"] != "unavailable")) {
				return fmt.Errorf("unexpected RDS TLS apply evidence for %s: %+v", id, got)
			}
		}
	}
	routingFixture.Store(true)
	const aclQuery = `resources | include posture | where kind == "subnet" | fields id, attributes.posture.network_acl_rules`
	got, err = read(0, "query", aclQuery)
	if err != nil || len(got.Rows) != 1 || got.Rows[0]["id"] != ec2+"subnet/subnet-demo" {
		return fmt.Errorf("unexpected AWS subnet ACL result: %+v (%v)", got, err)
	}
	rules, _ := got.Rows[0]["attributes.posture.network_acl_rules"].([]any)
	if len(rules) != 3 || rules[0].(map[string]any)["port_from"] != float64(443) || rules[1].(map[string]any)["cidr"] != "::/0" || rules[2].(map[string]any)["direction"] != "egress" {
		return fmt.Errorf("unexpected AWS ordered ACL rule evidence: %+v", rules)
	}
	wrongACLOwner.Store(true)
	got, err = read(1, "query", aclQuery)
	if err != nil || got.Status != "partial" || len(got.Rows) != 1 || got.Rows[0]["attributes.posture.network_acl_rules"] != nil {
		return fmt.Errorf("AWS subnet ACL accepted a foreign owner: %+v (%v)", got, err)
	}
	wrongACLOwner.Store(false)
	got, err = read(0, "query", `resources | include posture | where kind == "network_interface" | fields id, attributes.posture.route_table_association, attributes.posture.ipv4_has_public_address, attributes.posture.ipv4_default_route_via_internet_gateway`)
	if err != nil || len(got.Rows) != 1 || got.Rows[0]["id"] != ec2+"network-interface/eni-demo" || got.Rows[0]["attributes.posture.route_table_association"] != "main" || got.Rows[0]["attributes.posture.ipv4_has_public_address"] != true || got.Rows[0]["attributes.posture.ipv4_default_route_via_internet_gateway"] != true {
		return fmt.Errorf("interface did not resolve its implicit main route table: %+v (%v)", got, err)
	}
	routeStateMissing.Store(true)
	got, err = read(1, "query", `resources | include posture | where kind == "network_interface" | fields attributes.posture.ipv4_has_public_address, attributes.posture.ipv4_default_route_via_internet_gateway, attributes.evidence.posture.ipv4_default_route_via_internet_gateway`)
	if err != nil || got.Status != "partial" || len(got.Rows) != 1 || got.Rows[0]["attributes.posture.ipv4_has_public_address"] != true ||
		got.Rows[0]["attributes.posture.ipv4_default_route_via_internet_gateway"] != nil || got.Rows[0]["attributes.evidence.posture.ipv4_default_route_via_internet_gateway"] != "unavailable" {
		return fmt.Errorf("incomplete route was rendered as a known route state: %+v (%v)", got, err)
	}
	checks = append(checks, "AWS interface inventory joins public IP, security group membership and implicit route-table associations")
	checks = append(checks, "AWS subnet network ACL ordering, IPv4/IPv6 evidence and foreign owner rejection")
	checks = append(checks, "batch CloudTrail and IAM evidence, RDS TLS binding and pending reboot semantics")
	checks = append(checks, "standalone AWS resource posture, AWS Backup completion, IAM credential report and CloudTrail audit evidence")
	return nil
}
