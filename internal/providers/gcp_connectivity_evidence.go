package providers

import (
	"context"
	"net/http"
	"regexp"
	"time"

	"mcpcloud/internal/model"
	"mcpcloud/internal/provider"
)

const gcpConnectivityEvidenceOperation = "gcp.networkmanagement.get_connectivity_test_evidence"

func gcpConnectivityEvidenceSpec() provider.Operation {
	return operationEvidence(operation(gcpConnectivityEvidenceOperation, model.ProviderGCP, "networkmanagement", "Read historical configuration analysis and probing results from one existing scoped Connectivity Test", detailParameters("project_id", "test_id")),
		"networkmanagement.connectivitytests.get", "attributes.configuration_result attributes.configuration_verified_at attributes.probing_result attributes.probing_verified_at attributes.evidence")
}

var gcpConnectivityTestID = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

func (a *gcpAdapter) readConnectivityEvidence(ctx context.Context, req provider.NativeRequest) (provider.Page, error) {
	op := gcpConnectivityEvidenceSpec()
	if err := op.ValidateParams(req.Params); err != nil {
		return provider.Page{}, deepParameterError(op.Name, err)
	}
	if req.PageToken != "" {
		return provider.Page{}, &provider.Error{Code: "invalid_cursor", Operation: op.Name, Message: "one stored Connectivity Test returns one row"}
	}
	if !networkServiceAllowed(a.profile, op.Service) {
		return provider.Page{}, &provider.Error{Code: "scope_not_allowed", Operation: op.Name, Message: "profile services must allow network or networkmanagement"}
	}
	if req.Region != "" && req.Region != "global" {
		return provider.Page{}, &provider.Error{Code: "invalid_region", Operation: op.Name, Message: "Connectivity Test evidence is global"}
	}
	project, _ := nativeLiteral(req.Params, "project_id")
	test, _ := nativeLiteral(req.Params, "test_id")
	if !validGCPIdentifier(project) || !gcpConnectivityTestID.MatchString(test) {
		return provider.Page{}, &provider.Error{Code: "invalid_parameter", Operation: op.Name, Message: "one exact project and existing Connectivity Test ID are required"}
	}
	scope := "projects/" + project
	if _, err := a.scope(scope); err != nil {
		return provider.Page{}, attributeInstanceDetailError(err, op.Name)
	}
	client, err := a.httpClient(ctx)
	if err != nil {
		return provider.Page{}, attributeInstanceDetailError(err, op.Name)
	}
	path := scope + "/locations/global/connectivityTests/" + test
	type result struct{ Result, VerifyTime string }
	var data struct {
		Name                                string
		ReachabilityDetails, ProbingDetails *result
	}
	page := provider.Page{Requests: 1}
	endpoint := "https://networkmanagement.googleapis.com/v1/" + path + "?fields=name%2CreachabilityDetails%28result%2CverifyTime%29%2CprobingDetails%28result%2CverifyTime%29"
	if err := gcpJSONRequest(ctx, client, http.MethodGet, endpoint, nil, op.Name, &data); err != nil {
		return page, err
	}
	if data.Name != path {
		return page, invalidDatabaseResponse(op.Name, "Google Cloud did not return the selected Connectivity Test")
	}
	row := newDeepDetailRow(a.Provider(), a.name, path, test, op.Service, "networkmanagement.googleapis.com/ConnectivityTest", "network", "connectivity_test", "global", project)
	attrs := row["attributes"].(map[string]any)
	state := map[string]any{"configuration_result": "not_collected", "probing_result": "not_collected", "current_reachability": "not_collected"}
	attrs["evidence"] = state
	for key, observation := range map[string]*result{"configuration": data.ReachabilityDetails, "probing": data.ProbingDetails} {
		if observation == nil {
			continue
		}
		state[key+"_result"] = "unavailable"
		when, err := time.Parse(time.RFC3339Nano, observation.VerifyTime)
		if err != nil || observation.Result == "" || observation.Result == "RESULT_UNSPECIFIED" {
			continue
		}
		attrs[key+"_result"], attrs[key+"_verified_at"], state[key+"_result"] = observation.Result, when.UTC().Format(time.RFC3339Nano), "collected"
	}
	page.Rows, page.Scanned = []map[string]any{row}, 1
	return page, nil
}
