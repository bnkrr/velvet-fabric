//go:build linux

package linux

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/velvet-fabric/velvet-fabric/internal/reconcile"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestPrefixIPNetPreservesHostAddress(t *testing.T) {
	prefix := netip.MustParsePrefix("10.77.0.1/30")
	converted := prefixIPNet(prefix)
	if got, want := converted.IP.String(), "10.77.0.1"; got != want {
		t.Fatalf("converted IP = %q, want %q", got, want)
	}
	roundTrip, ok := prefixFromAddressIPNet(converted)
	if !ok || roundTrip != prefix {
		t.Fatalf("address round trip = %s, %v; want %s, true", roundTrip, ok, prefix)
	}
	network, ok := prefixFromIPNet(converted)
	if !ok || network != prefix.Masked() {
		t.Fatalf("route prefix round trip = %s, %v; want %s, true", network, ok, prefix.Masked())
	}
}

func TestWarmAdoptionRejectsIncompleteAllowedIPs(t *testing.T) {
	full := defaultAllowedIPs()
	for _, prefixes := range [][]net.IPNet{nil, full[:1], {full[0], full[0]}, {*prefixIPNet(netip.MustParsePrefix("192.0.2.0/24")), full[1]}} {
		if adoptableAllowedIPs(prefixes) {
			t.Fatalf("accepted incomplete receive configuration: %v", prefixes)
		}
	}
	if !adoptableAllowedIPs(full) || !adoptableAllowedIPs([]net.IPNet{full[1], full[0]}) {
		t.Fatal("rejected complete receive configuration")
	}
}

func TestEndpointRotationAndFreshHandshake(t *testing.T) {
	backend := New()
	key := wgtypes.Key{1}
	plan := reconcile.LinkPlan{InterfaceName: "vl-a-b", PeerPublicKey: key, Endpoints: []string{"192.0.2.1:5000", "192.0.2.2:5000"}}
	device := &wgtypes.Device{}
	if got, change := backend.endpointChoice(t.Context(), plan, device); got != 0 || !change {
		t.Fatalf("initial endpoint = %d, change=%v", got, change)
	}
	expire := func() {
		attempt := backend.attempts[plan.InterfaceName]
		attempt.since = time.Now().Add(-16 * time.Second)
		backend.attempts[plan.InterfaceName] = attempt
	}
	expire()
	if got, change := backend.endpointChoice(t.Context(), plan, device); got != 1 || !change {
		t.Fatalf("expired endpoint = %d, change=%v", got, change)
	}
	expire()
	device.Peers = []wgtypes.Peer{{PublicKey: key, Endpoint: &net.UDPAddr{IP: net.ParseIP("192.0.2.2"), Port: 5000}, LastHandshakeTime: time.Now()}}
	if got, change := backend.endpointChoice(t.Context(), plan, device); got != 1 || change {
		t.Fatalf("fresh handshake rotated endpoint: index=%d change=%v", got, change)
	}
}

func TestSingleEndpointRecoversAfterRoaming(t *testing.T) {
	for _, configured := range []string{"192.0.2.1:5000", "[2001:db8::1]:5000"} {
		t.Run(configured, func(t *testing.T) {
			backend := New()
			key := wgtypes.Key{1}
			plan := reconcile.LinkPlan{InterfaceName: "vl-a-b", PeerPublicKey: key, Endpoints: []string{configured}}
			roamed := "[2001:db8::2]:5000"
			if configured[0] == '[' {
				roamed = "192.0.2.2:5000"
			}
			endpoint, err := net.ResolveUDPAddr("udp", roamed)
			if err != nil {
				t.Fatal(err)
			}
			device := &wgtypes.Device{Peers: []wgtypes.Peer{{PublicKey: key, Endpoint: endpoint, LastHandshakeTime: time.Now()}}}
			if _, change := backend.endpointChoice(t.Context(), plan, device); change {
				t.Fatal("fresh authenticated roaming must survive adoption")
			}
			stale := time.Now().Add(-4 * time.Minute)
			device.Peers[0].LastHandshakeTime = stale
			backend.attempts[plan.InterfaceName] = endpointAttempt{since: stale, lastHandshake: stale}
			if index, change := backend.endpointChoice(t.Context(), plan, device); index != 0 || !change {
				t.Fatalf("stale roaming did not retry the sole configured endpoint: index=%d change=%v", index, change)
			}
			if _, change := backend.endpointChoice(t.Context(), plan, device); change {
				t.Fatal("repeated observation bypassed the candidate retry interval")
			}
		})
	}
}

func TestManagedLinkRoutePrefixUsesConfiguredPools(t *testing.T) {
	desired := &reconcile.DesiredState{
		LinkPoolV4:     netip.MustParsePrefix("10.240.0.0/16"),
		LinkPoolV6:     netip.MustParsePrefix("fd77::/48"),
		LoopbackPoolV6: netip.MustParsePrefix("fd78::/48"),
	}
	for _, raw := range []string{"10.240.1.0/30", "fd77::4/126", "fd78::1/128"} {
		if prefix := netip.MustParsePrefix(raw); !managedLinkRoutePrefix(desired, prefix) {
			t.Fatalf("configured pool did not own %s", prefix)
		}
	}
	for _, raw := range []string{"10.241.1.0/30", "fd79::1/128"} {
		if prefix := netip.MustParsePrefix(raw); managedLinkRoutePrefix(desired, prefix) {
			t.Fatalf("unconfigured pool unexpectedly owned %s", prefix)
		}
	}
}

func TestManagedRouteOnlyMatchesExplicitMetric(t *testing.T) {
	current := netlink.Route{Table: 20000, Protocol: StaticProtocol, Type: unix.RTN_UNICAST, Priority: 1024, LinkIndex: 10, Dst: prefixIPNet(netip.MustParsePrefix("2001:db8::/64"))}
	unspecified := managedRoute{route: current}
	unspecified.route.Priority = 0
	if !managedRouteMatches(current, unspecified) {
		t.Fatal("kernel-selected metric was compared for an unspecified metric")
	}
	value := uint32(10)
	explicit := managedRoute{route: current, metric: &value}
	explicit.route.Priority = int(value)
	if managedRouteMatches(current, explicit) {
		t.Fatal("different metric matched an explicitly configured metric")
	}
	current.Priority = int(value)
	if !managedRouteMatches(current, explicit) {
		t.Fatal("identical explicit metric did not match")
	}
}

func TestRoutesMatchOwnershipAndShape(t *testing.T) {
	prefix := prefixIPNet(netip.MustParsePrefix("192.0.2.0/24"))
	base := netlink.Route{Table: 20000, Protocol: StaticProtocol, Type: unix.RTN_UNICAST, Priority: 7, LinkIndex: 10, Dst: prefix}
	if !routesMatch(base, base) {
		t.Fatal("identical routes did not match")
	}
	differentLink := base
	differentLink.LinkIndex = 11
	if routesMatch(base, differentLink) {
		t.Fatal("unicast routes on different interfaces matched")
	}
	differentProtocol := base
	differentProtocol.Protocol = LinkProtocol
	if routesMatch(base, differentProtocol) {
		t.Fatal("routes with different owner protocols matched")
	}
	differentSource := base
	differentSource.Src = net.ParseIP("192.0.2.1")
	if routesMatch(base, differentSource) {
		t.Fatal("routes with different preferred sources matched")
	}
	unreachableA := base
	unreachableA.Type = unix.RTN_UNREACHABLE
	unreachableA.LinkIndex = 0
	unreachableB := unreachableA
	unreachableB.LinkIndex = 99
	if !routesMatch(unreachableA, unreachableB) {
		t.Fatal("non-unicast route comparison should ignore link index")
	}
}

func TestAdjacentInfrastructureIsAvailableAtSourceTableEntry(t *testing.T) {
	state := &reconcile.DesiredState{FabricTableID: 20000, LoopbackV6: netip.MustParseAddr("fd78::1"), Rules: []reconcile.RulePlan{
		{TableID: 100, Source: netip.MustParsePrefix("10.100.1.0/24")},
		{TableID: 100, Source: netip.MustParsePrefix("10.100.2.0/24")},
		{TableID: 100, Source: netip.MustParsePrefix("fd10::/64")},
	}}
	routes := materializedLinkRoutes(state, 7, []netip.Prefix{netip.MustParsePrefix("10.240.0.0/30")}, []netip.Addr{netip.MustParseAddr("fd78::2")})
	if len(routes) != 4 {
		t.Fatalf("adjacent routes not shared exactly once: %#v", routes)
	}
	for _, table := range []int{100, 20000} {
		count := 0
		for _, route := range routes {
			if route.Table == table {
				count++
			}
		}
		if count != 2 {
			t.Fatalf("table %d: expected both subnet and neighbor fallback", table)
		}
	}
}

func TestRulesMatchIncludesOwnershipAndSelectors(t *testing.T) {
	source := &net.IPNet{IP: net.ParseIP("10.100.1.0"), Mask: net.CIDRMask(24, 32)}
	base := netlink.NewRule()
	base.Family = netlink.FAMILY_V4
	base.Table = 20001
	base.Priority = 20001
	base.Protocol = uint8(StaticProtocol)
	base.Src = source
	if !rulesMatch(*base, *base) {
		t.Fatal("identical rules did not match")
	}
	differentProtocol := *base
	differentProtocol.Protocol = uint8(LinkProtocol)
	if rulesMatch(*base, differentProtocol) {
		t.Fatal("rules with different owner protocols matched")
	}
	differentDestination := *base
	differentDestination.Src = nil
	differentDestination.Dst = source
	if rulesMatch(*base, differentDestination) {
		t.Fatal("source and destination selectors matched")
	}
}

func TestIsLinkNotFoundHandlesNil(t *testing.T) {
	if isLinkNotFound(nil) {
		t.Fatal("nil error was treated as link-not-found")
	}
}

func TestDynamicOwnershipRequiresExactAliasAndType(t *testing.T) {
	owner := "velvet:link:local:dynamic:remote-a"
	device := &netlink.GenericLink{
		LinkAttrs: netlink.LinkAttrs{Name: "vdl-a-1234", Alias: owner},
		LinkType:  "wireguard",
	}
	if !isExactlyOwnedWireGuardInterface(device, owner) {
		t.Fatal("exact dynamic owner did not match")
	}
	if isExactlyOwnedWireGuardInterface(device, "velvet:link:local:dynamic:remote-b") {
		t.Fatal("a different Velvet owner alias matched")
	}
	device.LinkType = "dummy"
	if isExactlyOwnedWireGuardInterface(device, owner) {
		t.Fatal("a non-WireGuard interface matched")
	}
}

func TestDesiredRoutesAndRules(t *testing.T) {
	metric := uint32(42)
	desired := &reconcile.DesiredState{
		Routes: []reconcile.RoutePlan{
			{TableID: 20000, Prefix: netip.MustParsePrefix("0.0.0.0/0"), Type: reconcile.RouteThrow, Metric: &metric},
			{TableID: 20001, Prefix: netip.MustParsePrefix("fd00::/64"), Type: reconcile.RouteUnreachable},
		},
		Rules: []reconcile.RulePlan{
			{TableID: 20000, Priority: 20000, Source: netip.MustParsePrefix("10.0.0.0/8")},
			{TableID: 20001, Priority: 20001, Destination: netip.MustParsePrefix("fd00::/64")},
		},
	}
	routes, err := desiredNetlinkRoutes(desired)
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 2 || routes[0].route.Type != unix.RTN_THROW || routes[0].route.Priority != 42 || routes[1].route.Type != unix.RTN_UNREACHABLE {
		t.Fatalf("unexpected routes: %#v", routes)
	}
	rules := desiredNetlinkRules(desired)
	if len(rules) != 2 || rules[0].Src == nil || rules[0].Family != netlink.FAMILY_V4 || rules[1].Dst == nil || rules[1].Family != netlink.FAMILY_V6 {
		t.Fatalf("unexpected rules: %#v", rules)
	}
	desired.Routes[0].Type = 255
	if _, err := desiredNetlinkRoutes(desired); err == nil {
		t.Fatal("unsupported route type was accepted")
	}
}

func TestMaterializedLinkRoutes(t *testing.T) {
	state := &reconcile.DesiredState{FabricTableID: 20000, LoopbackV6: netip.MustParseAddr("fd00::1")}
	routes := materializedLinkRoutes(
		state,
		7,
		[]netip.Prefix{{}, netip.MustParsePrefix("10.0.0.2/30")},
		[]netip.Addr{{}, netip.MustParseAddr("fd00::2")},
	)
	if len(routes) != 2 {
		t.Fatalf("materialized %d routes, want 2", len(routes))
	}
	if got, ok := prefixFromIPNet(routes[0].Dst); !ok || got.String() != "10.0.0.0/30" {
		t.Fatalf("Link route destination = %v, %v", got, ok)
	}
	if routes[1].Src.String() != "fd00::1" || routeDestination(routes[1]) != "fd00::2/128" {
		t.Fatalf("peer loopback route = %#v", routes[1])
	}
}

func TestNetworkValueHelpers(t *testing.T) {
	prefix := netip.MustParsePrefix("192.0.2.4/30")
	addresses := []netlink.Addr{{IPNet: prefixIPNet(prefix)}}
	if !addressPresent(addresses, prefix) || addressPresent(addresses, netip.MustParsePrefix("192.0.2.8/30")) {
		t.Fatal("addressPresent returned the wrong result")
	}
	if !prefixAddressPresent([]netip.Prefix{prefix}, prefix.Addr()) || prefixAddressPresent(nil, prefix.Addr()) {
		t.Fatal("prefixAddressPresent returned the wrong result")
	}
	if !prefixesOverlap(prefix, netip.MustParsePrefix("192.0.2.5/32")) || prefixesOverlap(prefix, netip.MustParsePrefix("2001:db8::/64")) {
		t.Fatal("prefix overlap returned the wrong result")
	}
	if _, ok := prefixFromIPNet(nil); ok {
		t.Fatal("nil IPNet produced a prefix")
	}
}

func TestWireGuardValueHelpers(t *testing.T) {
	wanted := wgtypes.Key{1}
	removed := stalePeerRemovals([]wgtypes.Peer{{PublicKey: wanted}, {PublicKey: wgtypes.Key{2}}}, wanted)
	if len(removed) != 1 || !removed[0].Remove || removed[0].PublicKey != (wgtypes.Key{2}) {
		t.Fatalf("stale removals = %#v", removed)
	}
	now := time.Now()
	if endpointStale(now.Add(-time.Minute), now, nil) || !endpointStale(time.Time{}, now, nil) {
		t.Fatal("default endpoint staleness was wrong")
	}
	keepalive := 2 * time.Minute
	if endpointStale(now.Add(-4*time.Minute), now, &keepalive) || endpointStale(now, now, &keepalive) {
		t.Fatal("keepalive endpoint staleness was wrong")
	}
	allowed := defaultAllowedIPs()
	if len(allowed) != 2 || allowed[0].String() != "0.0.0.0/0" || allowed[1].String() != "::/0" {
		t.Fatalf("default allowed IPs = %v", allowed)
	}
}

func TestFallbackPriorityMigrationAndOrdering(t *testing.T) {
	for _, peer := range []string{"fd00::2", "192.0.2.2"} {
		routes := materializedLinkRoutes(&reconcile.DesiredState{FabricTableID: 20000}, 7, nil, []netip.Addr{netip.MustParseAddr(peer)})
		if routes[0].Priority <= 131007 || routes[0].Priority >= 131070 {
			t.Fatal("fallback priority outside finite/infinite Babel gap")
		}
		old := routes[0]
		old.Priority = 0
		if anyRouteMatches(old, routes) {
			t.Fatal("legacy high-priority adjacency survives migration")
		}
		if !anyRouteMatches(routes[0], routes) {
			t.Fatal("new fallback not recognized")
		}
	}
}

func TestLinkRouteMatchingUsesKernelDefaultMetric(t *testing.T) {
	state := &reconcile.DesiredState{FabricTableID: 20000}
	for _, prefix := range []string{"10.240.0.1/30", "fd77::1/126"} {
		local := netip.MustParsePrefix(prefix)
		wanted := materializedLinkRoutes(state, 10, []netip.Prefix{local}, nil)
		installed := wanted[0]
		if local.Addr().Is6() {
			installed.Priority = 1024
		}
		if !anyRouteMatches(installed, wanted) {
			t.Fatalf("installed numbered Link route rejected: %+v", installed)
		}
		installed.Priority++
		if anyRouteMatches(installed, wanted) {
			t.Fatalf("unexpected explicit metric accepted: %+v", installed)
		}
	}
}

func TestInstalledRouteRequiresKernelMetricAndForwardingShape(t *testing.T) {
	for _, prefix := range []string{"192.0.2.0/24", "2001:db8::/64"} {
		wanted := netlink.Route{Dst: prefixIPNet(netip.MustParsePrefix(prefix)), Table: 20000,
			Protocol: StaticProtocol, Type: unix.RTN_UNICAST, Scope: netlink.SCOPE_LINK, LinkIndex: 10}
		current := wanted
		if current.Dst.IP.To4() == nil {
			current.Priority = 1024
			current.Scope = netlink.SCOPE_UNIVERSE
		}
		if !installedRoutePresent(wanted, []netlink.Route{current}) {
			t.Fatalf("normalized kernel route should not be replaced: %+v", current)
		}
		for name, mutate := range map[string]func(*netlink.Route){
			"metric":    func(r *netlink.Route) { r.Priority++ },
			"protocol":  func(r *netlink.Route) { r.Protocol = 203 },
			"interface": func(r *netlink.Route) { r.LinkIndex++ },
			"scope":     func(r *netlink.Route) { r.Scope = netlink.SCOPE_HOST },
			"gateway":   func(r *netlink.Route) { r.Gw = net.ParseIP("192.0.2.1") },
			"multipath": func(r *netlink.Route) { r.MultiPath = []*netlink.NexthopInfo{{LinkIndex: 10}} },
		} {
			t.Run(prefix+"/"+name, func(t *testing.T) {
				broken := current
				mutate(&broken)
				if installedRoutePresent(wanted, []netlink.Route{broken}) {
					t.Fatal("changed or foreign route must not suppress repair")
				}
			})
		}
	}
}

func TestBootstrapEndpointSkipsUnresolvableCandidates(t *testing.T) {
	b := New()
	plan := reconcile.LinkPlan{InterfaceName: "vl-a-b", Endpoints: []string{"bad..name:5000", "192.0.2.2:5001", "[2001:db8::1]:5002"}}
	dev := &wgtypes.Device{}
	ep, err := b.bootstrapEndpoint(t.Context(), plan, dev)
	if err != nil || ep.String() != plan.Endpoints[1] {
		t.Fatalf("fallback %v %v", ep, err)
	}
	attempt := b.attempts[plan.InterfaceName]
	if attempt.index != 1 {
		t.Fatal("fallback index not saved")
	}
	attempt.since = time.Now().Add(-time.Minute)
	b.attempts[plan.InterfaceName] = attempt
	ep, err = b.bootstrapEndpoint(t.Context(), plan, dev)
	if err != nil || ep.String() != plan.Endpoints[2] {
		t.Fatalf("rotation %v %v", ep, err)
	}
	plan.Endpoints = []string{"bad..one:5001", "bad..two:5002"}
	if _, err = b.bootstrapEndpoint(t.Context(), plan, dev); err == nil || !strings.Contains(err.Error(), "bad..one") || !strings.Contains(err.Error(), "bad..two") {
		t.Fatalf("missing failures: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = resolveBootstrap(ctx, "192.0.2.2:5001", 1); err != nil {
		t.Fatal(err)
	}
	if _, err = b.bootstrapEndpoint(ctx, plan, dev); err != context.Canceled {
		t.Fatalf("cancellation: %v", err)
	}
}

func TestForwardingWritesOnlyWhenNeeded(t *testing.T) {
	dir := t.TempDir()
	on, off := filepath.Join(dir, "on"), filepath.Join(dir, "off")
	for path, value := range map[string]string{on: " 1\n", off: "0\n"} {
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := ensureForwarding([]string{on, off}); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{on: " 1\n", off: "1\n"} {
		if got, err := os.ReadFile(path); err != nil || string(got) != want {
			t.Fatalf("forwarding state %q: %v", got, err)
		}
	}
	if err := ensureForwarding([]string{filepath.Join(dir, "missing")}); err == nil {
		t.Fatal("missing sysctl accepted")
	}
}

func TestOwnedDummyCleanup(t *testing.T) {
	for _, tc := range []struct {
		name, alias string
		owned       bool
	}{
		{"vv-loop", "velvet:loopback:local", true}, {"vv-vfp", "velvet:vfp:local", true},
		{"vv-lo", "velvet:loopback:local", false}, {"vv-lo", "velvet:vfp:local", false},
		{"vv-loop", "velvet:loopback:other", false}, {"foreign", "velvet:other", false},
	} {
		dummy := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: tc.name, Alias: tc.alias}}
		if ownedNodeInterface(dummy, "local") != tc.owned {
			t.Error(tc)
		}
	}
}
