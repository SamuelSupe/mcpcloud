package gcp

import (
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

var gcpTagArgument = regexp.MustCompile(`^[A-Za-z0-9_./:-]+$`)

// normalizeCELSingleQuotes converts top-level single-quoted CEL string literals
// containing safe tag characters into double-quoted Go literals without corrupting
// single quotes that appear inside double-quoted strings.
func normalizeCELSingleQuotes(expr string) (string, bool) {
	var b strings.Builder
	b.Grow(len(expr))
	for i := 0; i < len(expr); {
		switch expr[i] {
		case '"':
			// Copy double-quoted literal verbatim without modifying single quotes inside.
			b.WriteByte('"')
			i++
			for i < len(expr) && expr[i] != '"' {
				if expr[i] == '\\' && i+1 < len(expr) {
					b.WriteByte(expr[i])
					b.WriteByte(expr[i+1])
					i += 2
					continue
				}
				b.WriteByte(expr[i])
				i++
			}
			if i >= len(expr) {
				return "", false
			}
			b.WriteByte('"')
			i++
		case '\'':
			start := i + 1
			j := start
			for j < len(expr) && expr[j] != '\'' {
				if expr[j] == '\\' {
					return "", false
				}
				j++
			}
			if j >= len(expr) {
				return "", false
			}
			inner := expr[start:j]
			if !gcpTagArgument.MatchString(inner) {
				return "", false
			}
			b.WriteByte('"')
			b.WriteString(inner)
			b.WriteByte('"')
			i = j + 1
		default:
			b.WriteByte(expr[i])
			i++
		}
	}
	return b.String(), true
}

// CEL tag conditions share Go's boolean precedence. Interpret only literal tag calls
// and boolean operators, leaving any other expression without a decision.
func evaluateGCPTagCondition(expression string, getTags func() (map[string]string, error)) shared.TosPolicyMatch {
	if len(expression) > 4096 {
		return shared.TosUnknown
	}
	input, ok := normalizeCELSingleQuotes(expression)
	if !ok {
		return shared.TosUnknown
	}
	root, err := parser.ParseExpr(input)
	if err != nil {
		return shared.TosUnknown
	}
	var eval func(ast.Expr) shared.TosPolicyMatch
	eval = func(e ast.Expr) shared.TosPolicyMatch {
		switch n := e.(type) {
		case *ast.ParenExpr:
			return eval(n.X)
		case *ast.Ident:
			switch n.Name {
			case "true":
				return shared.TosMatch
			case "false":
				return shared.TosNoMatch
			}
		case *ast.UnaryExpr:
			if n.Op == token.NOT {
				switch eval(n.X) {
				case shared.TosMatch:
					return shared.TosNoMatch
				case shared.TosNoMatch:
					return shared.TosMatch
				}
			}
		case *ast.BinaryExpr:
			var decisive, neutral shared.TosPolicyMatch
			switch n.Op {
			case token.LAND:
				decisive, neutral = shared.TosNoMatch, shared.TosMatch
			case token.LOR:
				decisive, neutral = shared.TosMatch, shared.TosNoMatch
			default:
				return shared.TosUnknown
			}
			left := eval(n.X)
			if left == decisive {
				return decisive
			}
			right := eval(n.Y)
			if left == neutral || right == decisive {
				return right
			}
		case *ast.CallExpr:
			return matchGCPTagCall(n, getTags)
		}
		return shared.TosUnknown
	}
	return eval(root)
}

func matchGCPTagCall(call *ast.CallExpr, getTags func() (map[string]string, error)) shared.TosPolicyMatch {
	method, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || call.Ellipsis.IsValid() {
		return shared.TosUnknown
	}
	resource, ok := method.X.(*ast.Ident)
	if !ok || resource.Name != "resource" {
		return shared.TosUnknown
	}
	var byID, hasKey bool
	switch method.Sel.Name {
	case "matchTag":
	case "matchTagId":
		byID = true
	case "hasTagKey":
		hasKey = true
	case "hasTagKeyId":
		hasKey, byID = true, true
	default:
		return shared.TosUnknown
	}
	if hasKey && len(call.Args) != 1 || !hasKey && len(call.Args) != 2 {
		return shared.TosUnknown
	}
	var args [2]string
	for i, arg := range call.Args {
		lit, ok := arg.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING || lit.Value[0] != '"' {
			return shared.TosUnknown
		}
		args[i] = lit.Value[1 : len(lit.Value)-1]
		if !gcpTagArgument.MatchString(args[i]) {
			return shared.TosUnknown
		}
	}
	key, value := args[0], args[1]
	if byID {
		k, valid := strings.CutPrefix(key, "tagKeys/")
		if !valid || !gcpAuditNumericID(k) {
			return shared.TosUnknown
		}
		if !hasKey {
			v, valid := strings.CutPrefix(value, "tagValues/")
			if !valid || !gcpAuditNumericID(v) {
				return shared.TosUnknown
			}
		}
	} else {
		if !strings.Contains(key, "/") {
			return shared.TosUnknown
		}
		value, key = key+"/"+value, "name:"+key
	}
	tags, err := getTags()
	if err != nil {
		return shared.TosUnknown
	}
	if actual, ok := tags[key]; ok && (hasKey || actual == value) {
		return shared.TosMatch
	}
	return shared.TosNoMatch
}

func gcpBucketEffectiveTags(bucket, region, op string, call func(string, string, any) error) (map[string]string, error) {
	if !shared.CloudRegionPattern.MatchString(region) || strings.Contains(region, ".") || region == "global" {
		return nil, shared.InvalidDatabaseResponse(op, "missing bucket location for regional tag lookup")
	}
	endpoint := "https://" + region + "-cloudresourcemanager.googleapis.com/v3/effectiveTags"
	tags := map[string]string{}
	params := url.Values{"parent": {"//storage.googleapis.com/projects/_/buckets/" + bucket}, "pageSize": {"100"}}
	seen := map[string]bool{}
	for {
		var result *struct {
			EffectiveTags []struct{ TagKey, TagValue, NamespacedTagKey, NamespacedTagValue string }
			NextPageToken string
		}
		if err := call(http.MethodGet, endpoint+"?"+params.Encode(), &result); err != nil {
			return nil, err
		}
		if result == nil {
			return nil, shared.InvalidDatabaseResponse(op, "missing effective tag response")
		}
		for _, tag := range result.EffectiveTags {
			key, keyOK := strings.CutPrefix(tag.TagKey, "tagKeys/")
			value, valueOK := strings.CutPrefix(tag.TagValue, "tagValues/")
			if !keyOK || !valueOK || !gcpAuditNumericID(key) || !gcpAuditNumericID(value) || tag.NamespacedTagKey == "" || !strings.HasPrefix(tag.NamespacedTagValue, tag.NamespacedTagKey+"/") || tags[tag.TagKey] != "" || tags["name:"+tag.NamespacedTagKey] != "" {
				return nil, shared.InvalidDatabaseResponse(op, "invalid, dynamic or repeated effective tag")
			}
			tags[tag.TagKey], tags["name:"+tag.NamespacedTagKey] = tag.TagValue, tag.NamespacedTagValue
		}
		if result.NextPageToken == "" {
			return tags, nil
		}
		if len(result.NextPageToken) > 4096 || seen[result.NextPageToken] {
			return nil, shared.InvalidDatabaseResponse(op, "invalid effective tag continuation")
		}
		seen[result.NextPageToken] = true
		params.Set("pageToken", result.NextPageToken)
	}
}
