package shared

import (
	"encoding/json"
	"fmt"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	AlibabaACKMonitoringOperation = "alibaba.cs.get_metrics_server_config"
	AlibabaPolarDBDetailOperation = "alibaba.polardb.describe_db_cluster_attribute"
)

var ObsNetworkID = regexp.MustCompile(`^[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$`)
var GCPScopePattern = regexp.MustCompile(`^(projects|folders|organizations)/[A-Za-z0-9][A-Za-z0-9._:-]*$`)

func FirstDimension(dimensions map[string]string) string {
	for _, name := range []string{"InstanceId", "instance_id", "resource_id", "ResourceId", "ResourceID"} {
		if value := dimensions[name]; value != "" {
			return value
		}
	}
	return ""
}

func StringValue(value any) string {
	if value == nil {
		return ""
	}
	return fmt.Sprint(value)
}

func StringTags(values map[string]string) map[string]any {
	result := make(map[string]any, len(values))
	for key, value := range values {
		result[key] = value
	}
	return result
}

func NumericValue(value any) (float64, error) {
	switch item := value.(type) {
	case float64:
		return item, nil
	case json.Number:
		return item.Float64()
	case string:
		return strconv.ParseFloat(item, 64)
	default:
		return strconv.ParseFloat(fmt.Sprint(value), 64)
	}
}

func Deref(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func OneDeepDetailPage(row map[string]any) provider.Page {
	return provider.Page{Rows: []map[string]any{row}, Scanned: 1, Requests: 1}
}

func DeepParameterError(operation string, err error) error {
	return &provider.Error{Code: "invalid_parameter", Operation: operation, Message: err.Error()}
}

func DeepNotFound(operation, kind string) error {
	return &provider.Error{Code: "not_found", Operation: operation, Message: kind + " was not returned"}
}

func AwsDirectIdentifier(req provider.NativeRequest, key string) (string, error) {
	value, err := NativeIdentifier(req.Params, key)
	if err != nil {
		return "", &provider.Error{Code: "invalid_parameter", Operation: req.Operation, Message: err.Error()}
	}
	if value == "" {
		return "", &provider.Error{Code: "missing_parameter", Operation: req.Operation, Message: key + " is required"}
	}
	return value, nil
}

func ProviderHTTPStatus(response *http.Response, operation, code string) error {
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		return nil
	}
	if response.StatusCode == http.StatusForbidden {
		return &provider.Error{Code: "permission_denied", Operation: operation, Message: "cloud provider denied the resource read"}
	}
	body, _ := io.ReadAll(io.LimitReader(response.Body, 1024))
	return &provider.Error{Code: code, Operation: operation, Message: fmt.Sprintf("HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(body))), Retryable: response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500}
}

func SingleMetricSelector(metrics []string, minParts, maxParts int, operation string) (MetricSelector, error) {
	if len(metrics) != 1 {
		return MetricSelector{}, &provider.Error{Code: "invalid_metric", Operation: operation, Message: "this provider accepts exactly one metric selector per request"}
	}
	selector, err := ParseMetricSelector(metrics[0], minParts, maxParts)
	if err != nil {
		return MetricSelector{}, &provider.Error{Code: "invalid_metric", Operation: operation, Message: err.Error()}
	}
	return selector, nil
}

type LiveNode struct {
	Metadata struct {
		Name string `json:"name"`
		UID  string `json:"uid"`
	} `json:"metadata"`
	Spec struct {
		ProviderID    string `json:"providerID"`
		Unschedulable bool   `json:"unschedulable"`
	} `json:"spec"`
	Status struct {
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
		NodeInfo struct {
			KubeletVersion  string `json:"kubeletVersion"`
			OperatingSystem string `json:"operatingSystem"`
			Architecture    string `json:"architecture"`
		} `json:"nodeInfo"`
	} `json:"status"`
}

func LiveNodeRows(profile, project, region, cluster string, nodes []LiveNode) provider.Page {
	page := provider.Page{Requests: 2, Scanned: len(nodes)}
	for _, n := range nodes {
		row := BaseRow(model.ProviderGCP, profile, cluster+"/nodes/"+n.Metadata.Name, n.Metadata.Name, "kubernetes", "Node", region, project, time.Now())
		row["domain"] = "kubernetes"
		row["kind"] = "node"
		attrs := row["attributes"].(map[string]any)
		attrs["cluster"] = cluster
		attrs["provider_id"] = n.Spec.ProviderID
		attrs["unschedulable"] = n.Spec.Unschedulable
		attrs["kubelet_version"] = n.Status.NodeInfo.KubeletVersion
		attrs["operating_system"] = n.Status.NodeInfo.OperatingSystem
		attrs["architecture"] = n.Status.NodeInfo.Architecture
		attrs["data_source"] = "kubernetes_api"
		for _, c := range n.Status.Conditions {
			if c.Type == "Ready" {
				attrs["ready"] = c.Status
			}
		}
		page.Rows = append(page.Rows, row)
	}
	return page
}

func MatchOBSNetworkCondition(operator string, value any, id string) TosPolicyMatch {
	if id == "" || operator != "stringequals" && operator != "stringnotequals" {
		return TosUnknown
	}
	values, ok := value.([]any)
	if !ok {
		values = []any{value}
	}
	if len(values) == 0 {
		return TosUnknown
	}
	match := TosNoMatch
	for _, term := range values {
		s, ok := term.(string)
		if !ok || !ObsNetworkID.MatchString(s) {
			return TosUnknown
		}
		if s == id {
			match = TosMatch
		}
	}
	return TosPolicyNegate(match, operator == "stringnotequals")
}
