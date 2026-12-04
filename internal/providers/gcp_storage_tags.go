package providers

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

var gcpCELSingleQuotedTag = regexp.MustCompile(`'([A-Za-z0-9_./:-]+)'`)
var gcpTagArgument = regexp.MustCompile(`^[A-Za-z0-9_./:-]+$`)

// CEL tag conditions share Go's boolean precedence. Interpret only literal tag calls
// and boolean operators, leaving any other expression without a decision.
func evaluateGCPTagCondition(expression string, getTags func() (map[string]string, error)) tosPolicyMatch {
	if len(expression) > 4096 {
		return tosUnknown
	}
	input := gcpCELSingleQuotedTag.ReplaceAllString(expression, `"${1}"`)
	root, err := parser.ParseExpr(input)
	if err != nil {
		return tosUnknown
	}
	var eval func(ast.Expr) tosPolicyMatch
	eval = func(e ast.Expr) tosPolicyMatch {
		switch n := e.(type) {
		case *ast.ParenExpr:
			return eval(n.X)
		case *ast.Ident:
			switch n.Name {
			case "true":
				return tosMatch
			case "false":
				return tosNoMatch
			}
		case *ast.UnaryExpr:
			if n.Op == token.NOT {
				switch eval(n.X) {
				case tosMatch:
					return tosNoMatch
				case tosNoMatch:
					return tosMatch
				}
			}
		case *ast.BinaryExpr:
			var decisive, neutral tosPolicyMatch
			switch n.Op {
			case token.LAND:
				decisive, neutral = tosNoMatch, tosMatch
			case token.LOR:
				decisive, neutral = tosMatch, tosNoMatch
			default:
				return tosUnknown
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
		return tosUnknown
	}
	return eval(root)
}

func matchGCPTagCall(call *ast.CallExpr, getTags func() (map[string]string, error)) tosPolicyMatch {
	method, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || call.Ellipsis.IsValid() {
		return tosUnknown
	}
	resource, ok := method.X.(*ast.Ident)
	if !ok || resource.Name != "resource" {
		return tosUnknown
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
		return tosUnknown
	}
	if hasKey && len(call.Args) != 1 || !hasKey && len(call.Args) != 2 {
		return tosUnknown
	}
	var args [2]string
	for i, arg := range call.Args {
		lit, ok := arg.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING || lit.Value[0] != '"' {
			return tosUnknown
		}
		args[i] = lit.Value[1 : len(lit.Value)-1]
		if !gcpTagArgument.MatchString(args[i]) {
			return tosUnknown
		}
	}
	key, value := args[0], args[1]
	if byID {
		k, valid := strings.CutPrefix(key, "tagKeys/")
		if !valid || !gcpAuditNumericID(k) {
			return tosUnknown
		}
		if !hasKey {
			v, valid := strings.CutPrefix(value, "tagValues/")
			if !valid || !gcpAuditNumericID(v) {
				return tosUnknown
			}
		}
	} else {
		if !strings.Contains(key, "/") {
			return tosUnknown
		}
		value, key = key+"/"+value, "name:"+key
	}
	tags, err := getTags()
	if err != nil {
		return tosUnknown
	}
	if actual, ok := tags[key]; ok && (hasKey || actual == value) {
		return tosMatch
	}
	return tosNoMatch
}

func gcpBucketEffectiveTags(bucket, region, op string, call func(string, string, any) error) (map[string]string, error) {
	if !cloudRegionPattern.MatchString(region) || strings.Contains(region, ".") || region == "global" {
		return nil, invalidDatabaseResponse(op, "missing bucket location for regional tag lookup")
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
			return nil, invalidDatabaseResponse(op, "missing effective tag response")
		}
		for _, tag := range result.EffectiveTags {
			key, keyOK := strings.CutPrefix(tag.TagKey, "tagKeys/")
			value, valueOK := strings.CutPrefix(tag.TagValue, "tagValues/")
			if !keyOK || !valueOK || !gcpAuditNumericID(key) || !gcpAuditNumericID(value) || tag.NamespacedTagKey == "" || !strings.HasPrefix(tag.NamespacedTagValue, tag.NamespacedTagKey+"/") || tags[tag.TagKey] != "" || tags["name:"+tag.NamespacedTagKey] != "" {
				return nil, invalidDatabaseResponse(op, "invalid, dynamic or repeated effective tag")
			}
			tags[tag.TagKey], tags["name:"+tag.NamespacedTagKey] = tag.TagValue, tag.NamespacedTagValue
		}
		if result.NextPageToken == "" {
			return tags, nil
		}
		if len(result.NextPageToken) > 4096 || seen[result.NextPageToken] {
			return nil, invalidDatabaseResponse(op, "invalid effective tag continuation")
		}
		seen[result.NextPageToken] = true
		params.Set("pageToken", result.NextPageToken)
	}
}
