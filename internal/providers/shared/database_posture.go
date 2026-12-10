package shared

import (
	"github.com/SamuelSupe/cloudinquire/internal/config"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

func DatabasePostureAllowed(profile config.Profile, service string) bool {
	return len(profile.Services) == 0 || StringIn(profile.Services, "*") || StringIn(profile.Services, "database") || StringIn(profile.Services, service)
}

func DatabasePostureScope(profile config.Profile, service, op string, scopes []string) error {
	if !DatabasePostureAllowed(profile, service) {
		return &provider.Error{Code: "scope_not_allowed", Operation: op, Message: "profile services must allow the database domain or the provider database service"}
	}
	if len(scopes) != 1 {
		return &provider.Error{Code: "invalid_scope", Operation: op, Message: "database posture requires one explicit scope per target"}
	}
	return nil
}

func DatabaseField[T any](value *T) any {
	if value == nil {
		return nil
	}
	return *value
}

func ValueOrZero[T any](value *T) T {
	if value != nil {
		return *value
	}
	var zero T
	return zero
}

func ApplyDatabasePosture(row map[string]any, fields map[string]any) {
	evidence := map[string]any{
		"publicly_accessible": "not_collected", "allowed_source_cidrs": "not_collected",
		"transport_encryption_required": "not_collected", "transport_encryption_enabled": "not_collected", "encryption_enabled": "not_collected",
		"backup_enabled": "not_collected", "backup_retention_days": "not_collected", "backup_retention_count": "not_collected",
		"last_successful_backup_at": "not_collected",
	}
	posture := make(map[string]any, len(fields))
	for name, value := range fields {
		if value == nil {
			evidence[name] = "unavailable"
			continue
		}
		evidence[name] = "collected"
		posture[name] = value
	}
	attrs := row["attributes"].(map[string]any)
	attrs["posture"] = posture
	attrs["evidence"] = evidence
}

func DatabaseToggleEvidence(known bool) string {
	if known {
		return "collected"
	}
	return "unavailable"
}

func InvalidDatabaseResponse(op, message string) *provider.Error {
	return &provider.Error{Code: "invalid_provider_response", Operation: op, Message: message}
}
