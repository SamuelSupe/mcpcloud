package volcengine

import (
	"context"
	volctos "github.com/volcengine/ve-tos-golang-sdk/v2/tos"
	volcecs "github.com/volcengine/volcengine-go-sdk/service/ecs"
	volcrds "github.com/volcengine/volcengine-go-sdk/service/rdsmysqlv2"
	volcredis "github.com/volcengine/volcengine-go-sdk/service/redis"
	volcvke "github.com/volcengine/volcengine-go-sdk/service/vke"
	volc "github.com/volcengine/volcengine-go-sdk/volcengine"
	volcrequest "github.com/volcengine/volcengine-go-sdk/volcengine/request"
)

type volcengineInstanceDetailStub struct {
	capture **volcecs.DescribeInstancesInput
	output  *volcecs.DescribeInstancesOutput
	err     error
}

type volcengineRDSDeepStub struct {
	capture **volcrds.DescribeDBInstanceDetailInput
	err     error
}

func (s volcengineRDSDeepStub) DescribeDBInstanceDetailWithContext(_ volc.Context, input *volcrds.DescribeDBInstanceDetailInput, _ ...volcrequest.Option) (*volcrds.DescribeDBInstanceDetailOutput, error) {
	*s.capture = input
	return nil, s.err
}

type volcengineRedisDeepStub struct {
	capture **volcredis.DescribeDBInstanceDetailInput
	err     error
}

func (s volcengineRedisDeepStub) DescribeDBInstanceDetailWithContext(_ volc.Context, input *volcredis.DescribeDBInstanceDetailInput, _ ...volcrequest.Option) (*volcredis.DescribeDBInstanceDetailOutput, error) {
	*s.capture = input
	return nil, s.err
}

type volcengineVKEDetailDeepStub struct {
	capture         **volcvke.ListClustersInput
	clusterOutput   *volcvke.ListClustersOutput
	nodePoolCapture **volcvke.ListNodePoolsInput
	nodeCapture     **volcvke.ListNodesInput
	nodePoolOutput  *volcvke.ListNodePoolsOutput
	nodeOutput      *volcvke.ListNodesOutput
	err             error
}

type volcengineTOSDetailDeepStub struct {
	capture **volctos.GetBucketInfoInput
	err     error
}

func (s *volcengineTOSDetailDeepStub) GetBucketInfo(_ context.Context, input *volctos.GetBucketInfoInput) (*volctos.GetBucketInfoOutput, error) {
	*s.capture = input
	return nil, s.err
}

func (s *volcengineTOSDetailDeepStub) GetBucketACL(context.Context, *volctos.GetBucketACLInput) (*volctos.GetBucketACLOutput, error) {
	return nil, s.err
}

func (s *volcengineTOSDetailDeepStub) GetBucketVersioning(context.Context, *volctos.GetBucketVersioningInput) (*volctos.GetBucketVersioningOutputV2, error) {
	return nil, s.err
}

func (s *volcengineTOSDetailDeepStub) GetBucketLifecycle(context.Context, *volctos.GetBucketLifecycleInput) (*volctos.GetBucketLifecycleOutput, error) {
	return nil, s.err
}

func (s *volcengineTOSDetailDeepStub) GetBucketStat(context.Context, *volctos.GetBucketStatInput) (*volctos.GetBucketStatOutput, error) {
	return nil, s.err
}

func (s *volcengineTOSDetailDeepStub) Close() {}

func (s volcengineVKEDetailDeepStub) ListClustersWithContext(_ volc.Context, input *volcvke.ListClustersInput, _ ...volcrequest.Option) (*volcvke.ListClustersOutput, error) {
	if s.capture != nil {
		*s.capture = input
	}
	return s.clusterOutput, s.err
}

func (s volcengineVKEDetailDeepStub) ListNodePoolsWithContext(_ volc.Context, input *volcvke.ListNodePoolsInput, _ ...volcrequest.Option) (*volcvke.ListNodePoolsOutput, error) {
	if s.nodePoolCapture != nil {
		*s.nodePoolCapture = input
	}
	return s.nodePoolOutput, s.err
}

func (s volcengineVKEDetailDeepStub) ListNodesWithContext(_ volc.Context, input *volcvke.ListNodesInput, _ ...volcrequest.Option) (*volcvke.ListNodesOutput, error) {
	if s.nodeCapture != nil {
		*s.nodeCapture = input
	}
	return s.nodeOutput, s.err
}

func (s volcengineInstanceDetailStub) DescribeInstancesWithContext(_ volc.Context, input *volcecs.DescribeInstancesInput, _ ...volcrequest.Option) (*volcecs.DescribeInstancesOutput, error) {
	*s.capture = input
	return s.output, s.err
}
