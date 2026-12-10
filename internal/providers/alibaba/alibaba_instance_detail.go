package alibaba

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	aliecs "github.com/aliyun/alibaba-cloud-sdk-go/services/ecs"
	"strings"
	"time"
)

type alibabaECSDetailAPI interface {
	DescribeInstanceAttribute(*aliecs.DescribeInstanceAttributeRequest) (*aliecs.DescribeInstanceAttributeResponse, error)
}

var newAlibabaECSDetailClient = func(profile config.Profile, region string) (alibabaECSDetailAPI, error) {
	cred, err := alibabaSDKCredential(profile, "alibaba.ecs.describe_instance_attribute")
	if err != nil {
		return nil, err
	}
	return aliecs.NewClientWithOptions(region, alibabaSDKConfig(), cred)
}

func (a *alibabaAdapter) describeInstanceAttribute(ctx context.Context, request provider.NativeRequest, spec shared.InstanceDetailSpec) (provider.Page, error) {
	if err := ctx.Err(); err != nil {
		return provider.Page{}, err
	}
	if err := shared.ValidateInstanceDetailRequest(spec, request); err != nil {
		return provider.Page{}, err
	}
	account, err := shared.SingleDetailAccount(a.profile, spec.Operation)
	if err != nil {
		return provider.Page{}, err
	}
	region, err := shared.ExactDetailRegion(request.Region, a.profile.Regions, spec.Operation)
	if err != nil {
		return provider.Page{}, err
	}
	instanceID, err := shared.NativeIdentifier(request.Params, "instance_id")
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: spec.Operation, Message: err.Error()}
	}
	client, err := newAlibabaECSDetailClient(a.profile, region)
	if err != nil {
		return provider.Page{}, shared.AttributeInstanceDetailError(err, spec.Operation)
	}
	attachAlibabaTransport(ctx, client)
	sdkRequest := aliecs.CreateDescribeInstanceAttributeRequest()
	sdkRequest.Scheme = "https"
	sdkRequest.InstanceId = instanceID
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return provider.Page{}, ctx.Err()
		}
		sdkRequest.SetReadTimeout(remaining)
		sdkRequest.SetConnectTimeout(shared.MinDuration(10*time.Second, remaining))
	}
	response, err := client.DescribeInstanceAttribute(sdkRequest)
	if err != nil {
		return provider.Page{}, &provider.Error{Code: "alibaba_api_error", Operation: spec.Operation, Message: err.Error(), Retryable: shared.ContainsAny(strings.ToLower(err.Error()), "throttl", "timeout")}
	}
	if err := ctx.Err(); err != nil {
		return provider.Page{}, err
	}
	if response == nil || response.InstanceId != instanceID || response.RegionId != region {
		return provider.Page{Requests: 1}, &provider.Error{Code: "not_found", Operation: spec.Operation, Message: "ECS instance was not returned"}
	}
	return provider.Page{Rows: []map[string]any{a.alibabaInstanceDetailRow(response, account)}, Scanned: 1, Requests: 1}, nil
}

func (a *alibabaAdapter) alibabaInstanceDetailRow(detail *aliecs.DescribeInstanceAttributeResponse, account string) map[string]any {
	row := shared.NewInstanceDetailRow(a.Provider(), a.name, detail.InstanceId, detail.InstanceName, "ecs", "ALIYUN::ECS::Instance", detail.RegionId, account)
	row["zone"] = detail.ZoneId
	row["state"] = strings.ToLower(detail.Status)
	shared.SetDetailTime(row, "created_at", detail.CreationTime, time.RFC3339, time.RFC3339Nano)
	privateIPs := append([]string(nil), detail.VpcAttributes.PrivateIpAddress.IpAddress...)
	for _, address := range detail.InnerIpAddress.IpAddress {
		privateIPs = shared.AppendUniqueText(privateIPs, address)
	}
	publicIPs := append([]string(nil), detail.PublicIpAddress.IpAddress...)
	publicIPs = shared.AppendUniqueText(publicIPs, detail.EipAddress.IpAddress)
	attributes := row["attributes"].(map[string]any)
	attributes["instance_type"] = detail.InstanceType
	attributes["cpu_count"] = detail.Cpu
	attributes["memory_mb"] = detail.Memory
	attributes["image_id"] = detail.ImageId
	attributes["vpc_id"] = detail.VpcAttributes.VpcId
	attributes["subnet_id"] = detail.VpcAttributes.VSwitchId
	attributes["private_ip_addresses"] = privateIPs
	attributes["public_ip_addresses"] = publicIPs
	attributes["security_group_ids"] = append([]string(nil), detail.SecurityGroupIds.SecurityGroupId...)
	attributes["billing_mode"] = detail.InstanceChargeType
	shared.SetRelated(row, "security_group_ids", append([]string(nil), detail.SecurityGroupIds.SecurityGroupId...))
	row["native"].(map[string]any)["instance_type"] = detail.InstanceType
	return row
}
