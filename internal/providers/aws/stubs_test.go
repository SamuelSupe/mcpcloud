package aws

import (
	"context"
	awsbase "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"
)

type awsInstanceDetailStub struct {
	capture **ec2.DescribeInstancesInput
	output  *ec2.DescribeInstancesOutput
	err     error
}

type awsRDSDeepStub struct {
	capture **rds.DescribeDBInstancesInput
}

func (s awsRDSDeepStub) DescribeDBInstances(_ context.Context, input *rds.DescribeDBInstancesInput, _ ...func(*rds.Options)) (*rds.DescribeDBInstancesOutput, error) {
	*s.capture = input
	identifier := awsbase.ToString(input.DBInstanceIdentifier)
	return &rds.DescribeDBInstancesOutput{DBInstances: []rdstypes.DBInstance{{DBInstanceIdentifier: awsbase.String(identifier)}}}, nil
}

type awsEKSDeepStub struct {
	capture **eks.DescribeClusterInput
}

func (s awsEKSDeepStub) DescribeCluster(_ context.Context, input *eks.DescribeClusterInput, _ ...func(*eks.Options)) (*eks.DescribeClusterOutput, error) {
	*s.capture = input
	name := awsbase.ToString(input.Name)
	return &eks.DescribeClusterOutput{Cluster: &ekstypes.Cluster{Name: awsbase.String(name)}}, nil
}

func (s awsInstanceDetailStub) DescribeInstances(_ context.Context, input *ec2.DescribeInstancesInput, _ ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	*s.capture = input
	return s.output, s.err
}
