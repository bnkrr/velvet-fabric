package babel

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/netip"
	"path"
	"sort"
	"strings"
	"text/template"

	"github.com/velvet-fabric/velvet-fabric/internal/reconcile"
	"github.com/velvet-fabric/velvet-fabric/internal/spec"
)

//go:embed babel.toml.tmpl
var configSource string

var configTemplate = template.Must(template.New("babel.toml").Funcs(template.FuncMap{
	"quote": tomlString,
}).Parse(configSource))

// JSON string escapes are valid in TOML basic strings. TOML also forbids raw DEL.
func tomlString(value string) string {
	encoded, _ := json.Marshal(value)
	return strings.ReplaceAll(string(encoded), "\x7f", `\u007f`)
}

type configData struct {
	Plan                           *reconcile.BabelPlan
	ShutdownTimeoutMS              int64
	VFPInterface, ServiceInterface string
	Interfaces                     []string
	Origins                        []reconcile.BabelOrigin
	Import, Announce               routeFilter
	Views                          []exportView
}

type exportView struct {
	reconcile.BabelView
	Filter routeFilter
}

type routeFilter struct {
	Path  string
	Rules []filterRule
}

type filterRule struct {
	Source, Destination string
}

func Render(plan *reconcile.BabelPlan, linkOrigins map[string][]netip.Prefix) ([]byte, error) {
	interfaces := append([]string(nil), plan.Interfaces...)
	var admitted []string
	for name := range linkOrigins {
		matched := false
		for _, pattern := range interfaces {
			if ok, _ := path.Match(pattern, name); ok {
				matched = true
				break
			}
		}
		if !matched {
			admitted = append(admitted, name)
		}
	}
	sort.Strings(admitted)
	interfaces = append(interfaces, admitted...)
	if len(interfaces) == 0 {
		// Older Babel versions require a nonempty selector. This literal
		// exceeds Linux's 15-byte interface-name limit, so it cannot admit a device.
		interfaces = []string{"velvet-no-active-links"}
	}

	origins := append([]reconcile.BabelOrigin(nil), plan.Origins...)
	for _, prefixes := range linkOrigins {
		for _, prefix := range normalizePrefixes(prefixes) {
			origins = append(origins, reconcile.BabelOrigin{Destination: prefix.Masked()})
		}
	}
	origins = uniqueOrigins(origins)
	sort.Slice(origins, func(i, j int) bool {
		left := origins[i].Destination.String() + "|" + origins[i].Source.String()
		right := origins[j].Destination.String() + "|" + origins[j].Source.String()
		return left < right
	})

	// Protocol participation is independent of each table's installation filter.
	rules := allowedRoutes(plan.ImportPrefixes, plan.ImportSources)
	data := configData{
		Plan:              plan,
		ShutdownTimeoutMS: daemonShutdownTimeout.Milliseconds(),
		VFPInterface:      spec.VFPInterface,
		ServiceInterface:  spec.ServiceInterface,
		Interfaces:        interfaces,
		Origins:           origins,
		Import:            routeFilter{"policy.import", rules},
		Announce:          routeFilter{"policy.announce", rules},
	}
	for _, view := range plan.Views {
		rules := allowedRoutes(view.ReturnPrefixes, []netip.Prefix{view.Source})
		data.Views = append(data.Views, exportView{view, routeFilter{"export.views.filter", rules}})
	}
	var output bytes.Buffer
	if err := configTemplate.Execute(&output, data); err != nil {
		return nil, fmt.Errorf("render babel-rs configuration: %w", err)
	}
	return output.Bytes(), nil
}

// Ordinary returns match the all-sources prefix of the same address family.
func allowedRoutes(returns, sources []netip.Prefix) []filterRule {
	var rules []filterRule
	for _, prefix := range normalizePrefixes(returns) {
		zero := "::/0"
		if prefix.Addr().Is4() {
			zero = "0.0.0.0/0"
		}
		rules = append(rules, filterRule{Source: zero, Destination: prefix.String()})
	}
	for _, source := range normalizePrefixes(sources) {
		rules = append(rules, filterRule{Source: source.String()})
	}
	return rules
}

func normalizePrefixes(prefixes []netip.Prefix) []netip.Prefix {
	seen := make(map[netip.Prefix]struct{})
	var result []netip.Prefix
	for _, prefix := range prefixes {
		if !prefix.IsValid() || prefix.Addr().IsLinkLocalUnicast() {
			continue
		}
		prefix = prefix.Masked()
		if _, exists := seen[prefix]; exists {
			continue
		}
		seen[prefix] = struct{}{}
		result = append(result, prefix)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].String() < result[j].String() })
	return result
}

func uniqueOrigins(values []reconcile.BabelOrigin) []reconcile.BabelOrigin {
	type key struct{ destination, source netip.Prefix }
	seen := make(map[key]struct{})
	var result []reconcile.BabelOrigin
	for _, value := range values {
		value.Destination = value.Destination.Masked()
		if value.Source.IsValid() {
			value.Source = value.Source.Masked()
		}
		item := key{value.Destination, value.Source}
		if _, exists := seen[item]; exists {
			continue
		}
		seen[item] = struct{}{}
		result = append(result, value)
	}
	return result
}
