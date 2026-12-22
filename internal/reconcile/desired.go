package reconcile

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/velvet-fabric/velvet-fabric/internal/link"
	"github.com/velvet-fabric/velvet-fabric/internal/spec"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

const BabelDynamicProtocol = 203

// Managed Babel uses cost 96 and loopback origin metrics divisible by 96.
// Finite routes therefore end at 65535+65472; infinity exports at 131070.
const NeighborFallbackPriority = 131008

const DefaultKeepalive = 25 * time.Second

type RouteType uint8

const (
	RouteViaPeer RouteType = iota + 1
	RouteThrow
	RouteUnreachable
)

type DesiredState struct {
	// RetainedLinks protects verified runtime generations during startup cleanup.
	// They are not configured or treated as static peers.
	RetainedLinks  []LinkPlan `json:"-"`
	Ports          spec.PortChoice
	Durable        spec.DurableSettings
	UID            spec.NodeUID
	UUID           uuid.UUID
	FabricPSK      []byte
	LinkPoolV4     netip.Prefix
	LinkPoolV6     netip.Prefix
	LoopbackPoolV6 netip.Prefix
	LoopbackV6     netip.Addr
	VFPPort        int
	FabricTableID  int
	VFPOwnerAlias  string
	Forwarding     bool
	Links          []LinkPlan
	Routes         []RoutePlan
	Rules          []RulePlan
	Babel          *BabelPlan
	DynamicLinks   *DynamicLinksPlan
	PrivateKey     wgtypes.Key
}

type DynamicLinksPlan struct {
	Mode                   string
	AllowCandidatePrefixes []netip.Prefix
	RecoveryTimeout        time.Duration
}

type LinkPlan struct {
	WaitingPort bool // Runtime placeholder while a configured port is unavailable.
	Ports       spec.PortChoice
	// Probing keeps a tentative interface DOWN; ReceiveOnly gates outbound WG.
	Probing          bool
	ReceiveOnly      bool
	PeerName         string
	InterfaceName    string
	OwnerAlias       string
	PrivateKey       wgtypes.Key
	PeerPublicKey    wgtypes.Key
	PresharedKey     wgtypes.Key
	ListenPort       int
	Endpoints        []string
	Keepalive        *time.Duration
	BootstrapAddress netip.Prefix
	LinkOverrides    []string
}

type RoutePlan struct {
	TableID       int
	Prefix        netip.Prefix
	Type          RouteType
	PeerName      string
	InterfaceName string
	Metric        *uint32
}

type RulePlan struct {
	TableID     int
	Priority    int
	Source      netip.Prefix
	Destination netip.Prefix
}

type BabelPlan struct {
	Supervisor     string `json:",omitempty"`
	Executable     string
	ConfigPath     string
	ControlPath    string
	StatePath      string
	Interfaces     []string
	Origins        []BabelOrigin
	Views          []BabelView
	ImportPrefixes []netip.Prefix
	ImportSources  []netip.Prefix
	Protocol       uint8
	DeviceOnly     bool
	ManageRules    bool
}

type BabelOrigin struct {
	Destination netip.Prefix
	Source      netip.Prefix
	Metric      uint16
}

type BabelView struct {
	ReturnPrefixes []netip.Prefix
	TableID        int
	Source         netip.Prefix
	RulePriority   int
}

const DefaultStateDir = "/var/lib/velvet"

func (s *DesiredState) VFPHost() netip.Prefix {
	return netip.PrefixFrom(s.LoopbackV6, 128)
}

func BuildDesiredState(nodeSpec *spec.NodeSpec) (*DesiredState, error) {
	return BuildDesiredStateIn(nodeSpec, DefaultStateDir)
}

// BuildDesiredStateIn locates persistent instance files on the host's state filesystem.
func BuildDesiredStateIn(nodeSpec *spec.NodeSpec, stateDir string) (*DesiredState, error) {
	if err := nodeSpec.Validate(); err != nil {
		return nil, err
	}
	fabricPSK, err := spec.ParsePSK(nodeSpec.Fabric.PSK)
	if err != nil {
		return nil, err
	}
	link4, link6, loop6, err := spec.ParseFabricPrefixes(nodeSpec.Fabric)
	if err != nil {
		return nil, err
	}
	privateKey, err := spec.ParseKey(nodeSpec.Node.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("parse node private key: %w", err)
	}
	uid := nodeSpec.ParsedUUID()
	localLoop6, err := link.DeriveLoopbackV6(fabricPSK, uid, loop6, nodeSpec.Node.VFPAddress)
	if err != nil {
		return nil, fmt.Errorf("derive VFP address: %w", err)
	}
	desired := &DesiredState{
		Ports:   nodeSpec.DynamicPorts(),
		Durable: spec.EffectiveDurable(nodeSpec.DynamicLinks),
		UID:     nodeSpec.Node.UID, UUID: uid, FabricPSK: fabricPSK,
		LinkPoolV4: link4, LinkPoolV6: link6, LoopbackPoolV6: loop6,
		LoopbackV6: localLoop6, VFPPort: nodeSpec.Fabric.EffectiveVFPPort(),
		FabricTableID: nodeSpec.Fabric.EffectiveRoutingTableID(),
		VFPOwnerAlias: "velvet:vfp:" + uid.String(),
		Forwarding:    len(nodeSpec.Fabric.StaticRoutes) > 0 || len(nodeSpec.Domains) > 0 || nodeSpec.Babel.IsEnabled(),
		PrivateKey:    privateKey,
	}
	if nodeSpec.DynamicLinks != nil {
		dynamic := &DynamicLinksPlan{Mode: nodeSpec.DynamicLinks.Mode, RecoveryTimeout: 30 * time.Minute}
		if nodeSpec.DynamicLinks.RecoveryTimeoutSeconds != nil {
			dynamic.RecoveryTimeout = time.Duration(*nodeSpec.DynamicLinks.RecoveryTimeoutSeconds) * time.Second
		}
		for _, raw := range nodeSpec.DynamicLinks.AllowCandidatePrefixes {
			dynamic.AllowCandidatePrefixes = append(dynamic.AllowCandidatePrefixes, netip.MustParsePrefix(raw))
		}
		desired.DynamicLinks = dynamic
	}
	ports := map[int]string{}
	links := make(map[string]LinkPlan, len(nodeSpec.Peers))
	for _, peer := range nodeSpec.Peers {
		peerKey, err := spec.ParseKey(peer.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("peer %q public key: %w", peer.Name, err)
		}
		bootstrap, err := link.DeriveBootstrap(fabricPSK, privateKey, peerKey, nodeSpec.Node.UID, peer)
		if err != nil {
			return nil, fmt.Errorf("peer %q: %w", peer.Name, err)
		}
		if other, exists := ports[bootstrap.ListenPort]; exists && bootstrap.ListenPort != 0 {
			return nil, fmt.Errorf("peer %q and peer %q use listen port %d; set different listen_ports", peer.Name, other, bootstrap.ListenPort)
		}
		ports[bootstrap.ListenPort] = peer.Name
		var keepalive *time.Duration
		if peer.PersistentKeepaliveSeconds != nil {
			value := time.Duration(*peer.PersistentKeepaliveSeconds) * time.Second
			keepalive = &value
		}
		item := LinkPlan{
			Ports:    nodeSpec.PeerPorts(peer),
			PeerName: peer.Name, InterfaceName: bootstrap.InterfaceName,
			OwnerAlias: "velvet:link:" + uid.String() + ":" + peer.Name,
			PrivateKey: privateKey, PeerPublicKey: peerKey, PresharedKey: bootstrap.PresharedKey,
			ListenPort: nodeSpec.PeerPorts(peer).Port, Endpoints: append([]string(nil), peer.Endpoints...), Keepalive: keepalive,
			BootstrapAddress: bootstrap.LocalAddress,
			LinkOverrides:    append([]string(nil), peer.LinkAddresses...),
		}
		desired.Links = append(desired.Links, item)
		links[peer.Name] = item
	}
	if err := compileRouting(desired, nodeSpec, links); err != nil {
		return nil, err
	}
	if nodeSpec.Babel.IsEnabled() {
		desired.Babel = compileBabel(desired, nodeSpec, stateDir)
	}
	return desired, nil
}

// Kernel rule priorities are independent of the user-visible table IDs.
const DomainRulePriority = 20000
const FabricRulePriority = 20010
const UnreachableMetric uint32 = 2147483647

func sortedDomainNames(nodeSpec *spec.NodeSpec) []string {
	names := make([]string, 0, len(nodeSpec.Domains))
	for name := range nodeSpec.Domains {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func sourcePrefixes(domain spec.DomainSpec) []netip.Prefix {
	result := make([]netip.Prefix, 0, len(domain.SourcePrefixes))
	for _, raw := range domain.SourcePrefixes {
		result = append(result, netip.MustParsePrefix(raw))
	}
	return result
}

// SharedTables returns the base table and each loaded Domain with sources
// of the given family, once regardless of how many source aliases it has.
func (s *DesiredState) SharedTables(ipv4 bool) []int {
	tables := []int{s.FabricTableID}
	seen := map[int]bool{s.FabricTableID: true}
	for _, rule := range s.Rules {
		if rule.Source.IsValid() && rule.Source.Addr().Is4() == ipv4 && !seen[rule.TableID] {
			seen[rule.TableID] = true
			tables = append(tables, rule.TableID)
		}
	}
	return tables
}

func sharedPrefixes(nodeSpec *spec.NodeSpec, names []string) []netip.Prefix {
	prefixes := nodeSpec.Fabric.InfrastructurePrefixes()
	for _, name := range names {
		prefixes = append(prefixes, sourcePrefixes(nodeSpec.Domains[name])...)
	}
	return prefixes
}

func compileRouting(desired *DesiredState, nodeSpec *spec.NodeSpec, links map[string]LinkPlan) error {
	names := sortedDomainNames(nodeSpec)
	for _, name := range names {
		domain := nodeSpec.Domains[name]
		for _, prefix := range sourcePrefixes(domain) {
			desired.Rules = append(desired.Rules, RulePlan{TableID: domain.SourceTableID, Priority: DomainRulePriority, Source: prefix})
		}
	}
	tables := map[bool][]int{true: desired.SharedTables(true), false: desired.SharedTables(false)}
	guard := func(table int, prefix netip.Prefix) {
		metric := UnreachableMetric
		desired.Routes = append(desired.Routes, RoutePlan{TableID: table, Prefix: prefix, Type: RouteUnreachable, Metric: &metric})
	}
	seen := map[netip.Prefix]bool{}
	for _, prefix := range sharedPrefixes(nodeSpec, names) {
		if seen[prefix] {
			continue
		}
		seen[prefix] = true
		desired.Rules = append(desired.Rules, RulePlan{TableID: desired.FabricTableID, Priority: FabricRulePriority, Destination: prefix})
		for _, table := range tables[prefix.Addr().Is4()] {
			guard(table, prefix)
		}
	}
	// At an equal destination a Domain's explicit business path wins over
	// inherited static routes, regardless of Domain iteration order.
	type destination struct {
		table  int
		prefix netip.Prefix
	}
	overrides := map[destination]bool{}
	var shared []RoutePlan
	addShared := func(route RoutePlan) { shared = append(shared, route) }
	addBusiness := func(route RoutePlan) {
		overrides[destination{route.TableID, route.Prefix}] = true
		desired.Routes = append(desired.Routes, route)
	}
	if err := compilePeerRoutes(nodeSpec.Fabric.StaticRoutes, desired.FabricTableID, links, addShared); err != nil {
		return err
	}
	for _, name := range names {
		domain := nodeSpec.Domains[name]
		for _, canonical := range canonicalSources(domain.SourcePrefixes) {
			guard(domain.SourceTableID, netip.PrefixFrom(canonical.Addr(), 0).Masked())
		}
		if err := compilePeerRoutes(domain.StaticRoutes, domain.SourceTableID, links, func(route RoutePlan) {
			if domain.IsAccessPrefix(route.Prefix) {
				addShared(route)
			} else {
				addBusiness(route)
			}
		}); err != nil {
			return fmt.Errorf("domain %q: %w", name, err)
		}
		for _, announcement := range domain.Announcements {
			prefix := netip.MustParsePrefix(announcement.Prefix)
			if !domain.IsAccessPrefix(prefix) {
				addBusiness(RoutePlan{TableID: domain.SourceTableID, Prefix: prefix, Type: RouteThrow})
			}
		}
	}
	for _, route := range shared {
		for _, table := range tables[route.Prefix.Addr().Is4()] {
			if !overrides[destination{table, route.Prefix}] {
				route.TableID = table
				desired.Routes = append(desired.Routes, route)
			}
		}
	}
	return nil
}

func compileBabel(desired *DesiredState, nodeSpec *spec.NodeSpec, stateDir string) *BabelPlan {
	executable := nodeSpec.Babel.Executable
	if executable == "" {
		executable = "babel-rs"
	}
	runtimeRoot := filepath.Join("/run/velvet-babel", desired.UUID.String())
	stateRoot := filepath.Join(stateDir, desired.UUID.String())
	names := sortedDomainNames(nodeSpec)
	ordinary := sharedPrefixes(nodeSpec, names)
	plan := &BabelPlan{
		Executable: executable, ConfigPath: filepath.Join(stateRoot, "babel-rs.toml"), ControlPath: filepath.Join(runtimeRoot, "babel-rs.ctl"), StatePath: filepath.Join(stateRoot, "babel-rs-state.toml"),
		Protocol: BabelDynamicProtocol, DeviceOnly: true, ManageRules: false,
		ImportPrefixes: ordinary,
		Views:          []BabelView{{TableID: desired.FabricTableID, ReturnPrefixes: ordinary}},
	}
	for _, name := range names {
		domain := nodeSpec.Domains[name]
		for _, canonical := range canonicalSources(domain.SourcePrefixes) {
			plan.ImportSources = append(plan.ImportSources, canonical)
			var family []netip.Prefix
			for _, prefix := range ordinary {
				if prefix.Addr().Is4() == canonical.Addr().Is4() {
					family = append(family, prefix)
				}
			}
			plan.Views = append(plan.Views, BabelView{TableID: domain.SourceTableID, Source: canonical, RulePriority: DomainRulePriority, ReturnPrefixes: family})
			for _, announcement := range domain.Announcements {
				prefix := netip.MustParsePrefix(announcement.Prefix)
				if !domain.IsAccessPrefix(prefix) && prefix.Addr().Is4() == canonical.Addr().Is4() {
					plan.Origins = append(plan.Origins, BabelOrigin{Destination: prefix, Source: canonical, Metric: announcementMetric(announcement)})
				}
			}
		}
		for _, announcement := range domain.Announcements {
			prefix := netip.MustParsePrefix(announcement.Prefix)
			if domain.IsAccessPrefix(prefix) {
				plan.Origins = append(plan.Origins, BabelOrigin{Destination: prefix, Metric: announcementMetric(announcement)})
			}
		}
	}
	return plan
}

func canonicalSources(raw []string) []netip.Prefix {
	seen := map[bool]bool{}
	var result []netip.Prefix
	for _, value := range raw {
		prefix, _ := netip.ParsePrefix(value)
		family := prefix.Addr().Is4()
		if seen[family] {
			continue
		}
		seen[family] = true
		result = append(result, prefix)
	}
	return result
}

func announcementMetric(value spec.Announcement) uint16 {
	if value.Metric == nil {
		return 0
	}
	return uint16(*value.Metric)
}

func compilePeerRoutes(routes spec.Routes, tableID int, links map[string]LinkPlan, addRoute func(RoutePlan)) error {
	peerNames := make([]string, 0, len(routes))
	for name := range routes {
		peerNames = append(peerNames, name)
	}
	sort.Strings(peerNames)
	for _, peerName := range peerNames {
		link, exists := links[peerName]
		if !exists {
			return fmt.Errorf("route references unknown peer %q", peerName)
		}
		for _, item := range routes[peerName] {
			prefix, err := netip.ParsePrefix(item.Prefix)
			if err != nil {
				return fmt.Errorf("route prefix %q: %w", item.Prefix, err)
			}
			var metric *uint32
			if item.Metric != nil {
				value := *item.Metric
				metric = &value
			}
			addRoute(RoutePlan{TableID: tableID, Prefix: prefix, Type: RouteViaPeer, PeerName: peerName, InterfaceName: link.InterfaceName, Metric: metric})
		}
	}
	return nil
}
