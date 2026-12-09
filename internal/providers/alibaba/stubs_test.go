package alibaba

import (
	"fmt"
	alics "github.com/aliyun/alibaba-cloud-sdk-go/services/cs"
	aliecs "github.com/aliyun/alibaba-cloud-sdk-go/services/ecs"
	alirds "github.com/aliyun/alibaba-cloud-sdk-go/services/rds"
)

type alibabaInstanceDetailStub struct {
	capture  **aliecs.DescribeInstanceAttributeRequest
	response *aliecs.DescribeInstanceAttributeResponse
	err      error
}

type alibabaRDSDeepStub struct {
	capture **alirds.DescribeDBInstanceAttributeRequest
}

func (s alibabaRDSDeepStub) DescribeDBInstanceAttribute(request *alirds.DescribeDBInstanceAttributeRequest) (*alirds.DescribeDBInstanceAttributeResponse, error) {
	*s.capture = request
	return nil, fmt.Errorf("stub Alibaba RDS")
}

type alibabaCSDeepStub struct {
	capture **alics.DescribeClusterDetailRequest
}

func (s alibabaCSDeepStub) DescribeClusterDetail(request *alics.DescribeClusterDetailRequest) (*alics.DescribeClusterDetailResponse, error) {
	*s.capture = request
	return nil, fmt.Errorf("stub Alibaba CS")
}

func (s alibabaInstanceDetailStub) DescribeInstanceAttribute(request *aliecs.DescribeInstanceAttributeRequest) (*aliecs.DescribeInstanceAttributeResponse, error) {
	*s.capture = request
	return s.response, s.err
}
