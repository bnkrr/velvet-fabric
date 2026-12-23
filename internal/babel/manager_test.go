package babel

import (
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/velvet-fabric/velvet-fabric/internal/reconcile"
)

func renderConfig(t *testing.T, plan *reconcile.BabelPlan, links map[string][]netip.Prefix) string {
	t.Helper()
	data, err := Render(plan, links)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestRenderManagedConfig(t *testing.T) {
	plan := &reconcile.BabelPlan{
		StatePath: "/tmp/\\state\"\t\a\x7f", Interfaces: []string{"vl-a-b", "vl-a-c"},
		Protocol: 203, DeviceOnly: true, ManageRules: false,
		Origins: []reconcile.BabelOrigin{
			{Destination: netip.MustParsePrefix("fd78::1/128")},
			{Destination: netip.MustParsePrefix("::/0"), Source: netip.MustParsePrefix("fd78::/64"), Metric: 20},
		},
		Views: []reconcile.BabelView{
			{TableID: 20000},
			{TableID: 20001, Source: netip.MustParsePrefix("10.0.0.0/8"), RulePriority: 20000},
		},
	}
	data := renderConfig(t, plan, map[string][]netip.Prefix{
		"vl-a-b": {netip.MustParsePrefix("10.240.0.1/30"), netip.MustParsePrefix("fe80::1/64")},
	})
	for _, expected := range []string{
		`state_file = "/tmp/\\state\"\t\u0007\u007f"`,
		"shutdown_timeout_ms = 5000\n\n[[interfaces]]",
		"[[interfaces]]\nmatch = [\"vl-a-b\", \"vl-a-c\"]\nlink_type = \"wired\"",
		`destination = "10.240.0.0/30"`,
		`destination = "fd78::1/128"`,
		"[[redistribute]]\ninterfaces = [\"vv-vfp\"]\nmetric = 0",
		"[[redistribute]]\ninterfaces = [\"vv-lo\"]\nmetric = \"address\"",
		"[interfaces.metric]\ntype = \"wired\"\nnominal_cost = 96",
		"destination = \"::/0\"\nsource = \"fd78::/64\"\nmetric = 20",
		"manage_rules = false",
		"table = 20001",
		`source = "10.0.0.0/8"`,
		"rule_priority = 20000",
	} {
		if !strings.Contains(data, expected) {
			t.Fatalf("rendered config missing %q:\n%s", expected, data)
		}
	}
	if strings.Contains(data, "fe80::") {
		t.Fatalf("link-local prefix must not be originated:\n%s", data)
	}
}

func TestProtocolAdmissionDoesNotDependOnTableFilters(t *testing.T) {
	first := netip.MustParsePrefix("192.0.2.0/24")
	second := netip.MustParsePrefix("198.51.100.0/24")
	plan := &reconcile.BabelPlan{
		ImportPrefixes: []netip.Prefix{first, second},
		ImportSources:  []netip.Prefix{first},
		Views:          []reconcile.BabelView{{TableID: 201, ReturnPrefixes: []netip.Prefix{first}}},
	}
	before := renderConfig(t, plan, nil)
	for _, field := range []string{
		"[policy.import]\ndefault = \"deny\"",
		"[policy.announce]\ndefault = \"deny\"",
		`source = { prefix = "0.0.0.0/0", match = "exact" }`,
		`destination = { prefix = "198.51.100.0/24", match = "within" }`,
		`source = { prefix = "192.0.2.0/24", match = "exact" }`,
		"[export.views.filter]\ndefault = \"deny\"",
	} {
		if !strings.Contains(before, field) {
			t.Fatalf("missing generic policy field %q", field)
		}
	}
	if strings.Contains(before, "ordinary_prefixes") {
		t.Fatal("obsolete Babel-specific whitelist emitted")
	}
	plan.Views[0].ReturnPrefixes = []netip.Prefix{second}
	after := renderConfig(t, plan, nil)
	if strings.SplitN(before, "[export]", 2)[0] != strings.SplitN(after, "[export]", 2)[0] {
		t.Fatal("table filter changed protocol participation")
	}
}

func TestRuntimeRoutingAdmissionAndWithdrawal(t *testing.T) {
	dir := t.TempDir()
	manager := New(&reconcile.BabelPlan{ConfigPath: filepath.Join(dir, "babel.toml"), StatePath: filepath.Join(dir, "state"), Interfaces: []string{"vl-static"}}, nil)
	render := func() string {
		t.Helper()
		data, _, err := manager.prepare()
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	initial := render()
	if !strings.Contains(initial, `match = ["vl-static"]`) {
		t.Fatal("configured static Link lost initial admission")
	}
	manager.SetLinkState("vl-static", true, nil)
	if render() != initial {
		t.Fatal("unnumbered static commit needlessly reloaded routing")
	}
	// A default unnumbered Link has no ordinary origin. Its committed interface
	// must still enter routing; filtering link-local origins must not erase it.
	manager.SetLinkState("vdl-second", true, []netip.Prefix{netip.MustParsePrefix("fe80::2/64")})
	manager.SetLinkState("vdl-first", true, nil)
	manager.SetLinkState("vl-static", true, nil)
	committed := render()
	if !strings.Contains(committed, `match = ["vl-static", "vdl-first", "vdl-second"]`) || strings.Contains(committed, "fe80::") {
		t.Fatalf("committed link-local routing set incorrect:\n%s", committed)
	}
	manager.SetLinkState("vdl-first", true, nil)
	if render() != committed {
		t.Fatal("idempotent commit changed routing config")
	}
	manager.SetLinkState("vdl-first", false, nil)
	withdrawn := render()
	if strings.Contains(withdrawn, "vdl-first") || !strings.Contains(withdrawn, "vdl-second") {
		t.Fatal("withdrawal removed wrong committed interface")
	}
	manager.SetLinkState("vdl-second", false, nil)
	manager.SetLinkState("vl-static", false, nil)
	if !strings.Contains(render(), `match = ["velvet-no-active-links"]`) {
		t.Fatal("withdrawn Link retained in routing")
	}
	manager.SetLinkState("vl-static", true, nil)
	if render() != initial {
		t.Fatal("recovered static Link did not regain routing admission")
	}
}
