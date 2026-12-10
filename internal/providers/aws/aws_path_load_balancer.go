package aws

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	elb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"strings"
)

func validPathLoadBalancer(value, account, region string) bool {
	id, err := arn.Parse(value)
	if err != nil || id.Service != "elasticloadbalancing" || id.AccountID != account || id.Region != region {
		return false
	}
	parts := strings.Split(id.Resource, "/")
	return len(parts) == 4 && parts[0] == "loadbalancer" && (parts[1] == "app" || parts[1] == "net" || parts[1] == "gwy") &&
		shared.CloudRegionPattern.MatchString(parts[2]) && shared.CloudRegionPattern.MatchString(parts[3])
}

func awsPathReferencesLB(attrs map[string]any, scope arn.ARN, lb string) bool {
	target, _ := arn.Parse(lb)
	if target.Partition != scope.Partition {
		return false
	}
	listener := target
	listener.Resource = "listener/" + strings.TrimPrefix(target.Resource, "loadbalancer/") + "/"
	for _, path := range []string{"forward_path", "return_path"} {
		components, _ := attrs[path].([]map[string]any)
		for _, row := range components {
			for _, field := range []string{"resource_arn", "listener_arn", "attached_to_arn"} {
				ref, _ := row[field].(string)
				if ref == lb {
					return true
				}
				tail, found := strings.CutPrefix(ref, listener.String())
				if found && shared.CloudRegionPattern.MatchString(tail) {
					return true
				}
			}
		}
	}
	return false
}

func readAWSPathLB(ctx context.Context, cfg awsbase.Config, req provider.NativeRequest, page *provider.Page, attrs, state map[string]any, id string) error {
	const lb, listeners = "current_load_balancer", "current_load_balancer_listeners"
	state[lb], state[listeners] = "not_collected", "not_collected"
	takeRequest := func() error {
		if req.RequestBudget > 0 && page.Requests >= req.RequestBudget {
			return &provider.Error{Code: "query_budget_exceeded", Operation: req.Operation}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		page.Requests++
		return nil
	}
	if err := takeRequest(); err != nil {
		return err
	}
	client := elb.NewFromConfig(cfg)
	result, err := client.DescribeLoadBalancers(ctx, &elb.DescribeLoadBalancersInput{LoadBalancerArns: []string{id}})
	if err != nil {
		err = awsReadError(ctx, req.Operation, "referenced load balancer", err)
		state[lb] = shared.StorageEvidenceState(err)
		return err
	}
	state[lb] = "unavailable"
	if len(result.LoadBalancers) != 1 || awsbase.ToString(result.NextMarker) != "" || awsbase.ToString(result.LoadBalancers[0].LoadBalancerArn) != id {
		return shared.InvalidDatabaseResponse(req.Operation, "ELB did not confirm the exact load balancer")
	}
	balancer := result.LoadBalancers[0]
	if balancer.State == nil || balancer.State.Code == "" || balancer.Scheme == "" {
		return shared.InvalidDatabaseResponse(req.Operation, "ELB omitted the load balancer state or scheme")
	}
	attrs[lb] = map[string]any{"arn": id, "state": string(balancer.State.Code), "scheme": string(balancer.Scheme), "type": string(balancer.Type)}
	state[lb] = "collected"
	var marker *string
	seenMarkers, seenListeners := map[string]bool{}, map[string]bool{}
	rows := []map[string]any{}
	defer func() {
		if len(rows) > 0 && state[listeners] != "collected" {
			attrs["observed_load_balancer_listeners"] = rows
		}
	}()
	listenerPrefix := strings.Replace(id, ":loadbalancer/", ":listener/", 1) + "/"
	for {
		if err := takeRequest(); err != nil {
			return err
		}
		result, err := client.DescribeListeners(ctx, &elb.DescribeListenersInput{LoadBalancerArn: &id, Marker: marker})
		if err != nil {
			err = awsReadError(ctx, req.Operation, "referenced load balancer listeners", err)
			state[listeners] = shared.StorageEvidenceState(err)
			return err
		}
		state[listeners] = "unavailable"
		for _, l := range result.Listeners {
			listener := awsbase.ToString(l.ListenerArn)
			tail, ok := strings.CutPrefix(listener, listenerPrefix)
			if !ok || !shared.CloudRegionPattern.MatchString(tail) || seenListeners[listener] || awsbase.ToString(l.LoadBalancerArn) != id || l.Protocol == "" || l.Port == nil || *l.Port < 1 || *l.Port > 65535 {
				return shared.InvalidDatabaseResponse(req.Operation, "invalid or unrelated ELB listener")
			}
			seenListeners[listener] = true
			rows = append(rows, map[string]any{"arn": listener, "protocol": string(l.Protocol), "port": *l.Port})
		}
		marker = result.NextMarker
		if marker == nil || *marker == "" {
			break
		}
		if seenMarkers[*marker] {
			return shared.InvalidDatabaseResponse(req.Operation, "ELB repeated a listener cursor")
		}
		seenMarkers[*marker] = true
	}
	attrs[listeners], state[listeners] = rows, "collected"
	return nil
}
