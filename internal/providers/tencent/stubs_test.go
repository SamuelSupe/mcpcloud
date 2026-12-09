package tencent

import (
	"fmt"
	tchttp "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/http"
	"strings"
	"testing"
)

type tencentDetailRequest struct {
	request tchttp.Request
}

type tencentInstanceDetailStub struct {
	capture *tencentDetailRequest
	body    []byte
	err     error
}

func assertTencentDeepRequest(t *testing.T, request tchttp.Request, service, version, action, bodyNeedle string) {
	t.Helper()
	if request == nil || request.GetService() != service || request.GetVersion() != version || request.GetAction() != action {
		t.Fatalf("Tencent request = %#v, want %s/%s/%s", request, service, version, action)
	}
	common, ok := request.(*tchttp.CommonRequest)
	if !ok {
		t.Fatalf("Tencent request type = %T, want *http.CommonRequest", request)
	}
	body, err := common.MarshalJSON()
	if err != nil {
		t.Fatalf("Tencent request body encoding error = %v", err)
	}
	if !strings.Contains(string(body), bodyNeedle) || !strings.Contains(string(body), `"Limit":1`) {
		t.Fatalf("Tencent request body = %s, want %s and Limit=1", body, bodyNeedle)
	}
}

func (s tencentInstanceDetailStub) Send(request tchttp.Request, response tchttp.Response) error {
	s.capture.request = request
	if s.err != nil {
		return s.err
	}
	commonResponse, ok := response.(*tchttp.CommonResponse)
	if !ok {
		return fmt.Errorf("unexpected Tencent response type %T", response)
	}
	return commonResponse.UnmarshalJSON(s.body)
}
