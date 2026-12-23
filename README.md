# Velvet Fabric

## Purpose

Velvet Fabric builds and maintains a routed network core from an initial set of
point-to-point WireGuard adjacencies. Each node runs one `velvetd`, described by
a local NodeSpec. The daemon creates a dedicated WireGuard interface for every
configured Peer, gives the node a stable IPv6 loopback, reconciles its network
state, and can add runtime Dynamic Links between already routed nodes.

Velvet supports both local static routing and optional distributed dynamic
routing. For dynamic routing, `velvetd` manages one independent
[`babel-rs`](https://github.com/bnkrr/babel-rs) process for all Links in the
node. Babel exchanges routes over the WireGuard interfaces; it is not carried
inside Velvet's own control protocol.

## Current scope

The current release provides:

- static WireGuard Links whose peer public keys and endpoint candidates are
  configured on both endpoints;
- link-local discovery and version-1 VFP sessions between adjacent nodes;
- a dedicated IPv6 VFP address and negotiated IPv4/IPv6 Link addresses;
- optional redistribution of externally managed IPv4 and IPv6 service addresses;
- idempotent reconciliation of Velvet-owned interfaces, routes, and policy
  rules;
- static Core routes and source-selected Domain routing tables;
- optional multi-hop route discovery through a supervised `babel-rs` daemon;
- optional distributed Dynamic-Link creation using routed VFP and endpoint
  observations from existing Links;
- transactional reload, local status, and graceful shutdown.

Dynamic Link uses a bounded evidence-driven candidate search, authenticated
UDP probes, active observations and same-port WireGuard handoff. Unsupported
NAT behavior or exhausted budgets retain the existing multi-hop path.
Access interfaces, access tunnels, and NAT are outside Velvet Core. An
announcement asserts that a prefix is already delivered locally by external
access configuration; it does not create that configuration.

The daemon and its reconciler currently target Linux. There is one `velvetd`
per Linux network namespace.

## Architecture

```text
NodeSpec
   |
   v
velvetd
   |-- WireGuard Links and stable node loopback
   |-- VFP over link-local TCP: Link negotiation, closed after establishment
   |-- VFP over link-local UDP: discovery, liveness and endpoint observations
   |-- VFP over routed loopbacks: node discovery and Dynamic-Link signalling
   |-- authenticated public UDP probes: path measurements before WG handoff
   |-- static Core routes and policy rules
   `-- optional managed babel-rs
          `-- standard Babel over link-local UDP: dynamic route propagation
```

WireGuard is the data plane. VFP is Velvet's inter-node control protocol and
does not transport routes. Babel is the dynamic routing protocol and does not
create WireGuard Links. Dynamic Links reuse the normal link-bound VFP
establishment procedure for final connectivity validation. Static routes
remain local desired state and are not propagated over VFP.

Dynamic-Link admission and resource lifetime live in `internal/runtime`;
[peer.go](internal/linkdiscovery/peer.go) runs each node's evidence-driven loop.
Routed VFP coordinates candidate batches and active measurements, public UDP
finds a reciprocal path, and same-port handoff enables the normal WG/VFP
commit procedure. An exhausted task releases its tentative Link and retains
the routed path. Recovery of a committed Link remains bounded and uses that
same Link without starting a new inference task.

The version-1 VFP specification is
[docs/protocol/VFP.md](docs/protocol/VFP.md). Informative design references are
kept under `docs/protocol/refs/`.

VFP's wire format is still in internal development. TCP sessions and UDP
link-local discovery now share an eight-byte `VFP\0` header and TLV encoding,
with wire Version remaining `1`. This revision does not accept the older TCP
header or `VFPD` discovery packets; upgrade all Fabric nodes together. Link-local
discovery and liveness, and routed admission updates, remain inside the Fabric.
Public underlay probes use separate leased sockets and an authenticated,
encrypted envelope; unauthorized datagrams receive no response.

## Quick start

For prebuilt archives and systemd installation, see the
[binary installation guide](packaging/README.md) and [migration notes](CHANGELOG.md).

For an offline, multi-node configuration form, open
[`web/config.html`](web/config.html) directly in a browser. It supports the full
NodeSpec, static and Babel routing examples, local key generation, validation
and ZIP export. The HTML is self-contained and needs no server or build step;
see the [generator notes](web/README.md).

Linux release archives contain `velvetd` and `velvetctl` for `amd64` and `arm64`,
with SHA256 checksums on the [Releases page](https://github.com/bnkrr/velvet-fabric/releases).
For optional managed dynamic routing, install the Babel build pinned in `tests/babel-revision` separately and
set `babel.executable` to its executable path in NodeSpec.

Build the daemon and local control client:

```sh
mkdir -p bin
go build -o bin/velvetd ./cmd/velvetd
go build -o bin/velvetctl ./cmd/velvetctl
```

To build all three binaries from local working trees, including uncommitted
changes, run `python3 scripts/build-local.py`. It uses the adjacent `babel-rs/`
checkout and writes a complete bundle under `.local/dist/latest/`. Install
the native Rust musl target first with `rustup target add "$(uname -m)-unknown-linux-musl"`.
On Linux, `--arch amd64` or `--arch arm64` selects a target explicitly and
writes to `.local/dist/<arch>/latest/`. Cross-build checks run via QEMU user mode.
Both Go executables disable CGO and Babel links statically against musl. Use
`--babel-source pinned` to build the Babel revision validated by Fabric E2E
without changing that checkout. See the [local build helper](scripts/README.md)
for toolchain options, checksums and installation.

See [validation](tests/README.md) for test coverage and [VM setup](tests/VM.md)
for the optional privileged test runners. Maintainers follow the
[release procedure](docs/RELEASING.md), including CI and E2E acceptance of the
release tag before publication.

A minimal NodeSpec for node `a` is:

```json
{
  "api_version": "velvet.io/v1alpha3",
  "kind": "NodeSpec",
  "fabric": {
    "psk": "<base64-32-byte-fabric-psk>",
    "vfp_prefix": "fd78:1234:5678::/48"
  },
  "node": {
    "uid": {"name": "a"},
    "private_key": "<inline-node-a-wireguard-private-key>"
  },
  "peers": [
    {
      "name": "b",
      "public_key": "<node-b-wireguard-public-key>",
      "endpoints": ["192.0.2.2:51002"],
      "listen_ports": 51001
    }
  ]
}
```

Node `b` uses the same Fabric PSK and VFP prefix, its own private key,
node `a`'s public key, local listen port `51002`, and an endpoint for node `a`
on port `51001`. Peer names are local readable aliases; the remote persistent
UUID is learned through VFP and is never configured.

Inspect all non-secret derived values before starting:

```sh
bin/velvetctl resolve --config node.json
```

If `node.uid.uuid` is absent, this first load generates a UUIDv4 and atomically
writes it back to the same JSON file. Because NodeSpec embeds the Fabric PSK
and node private key, Velvet requires a regular, non-symlink config file with
no group or other permissions (for example, mode `0600`). Start the daemon and
query its status:

```sh
sudo bin/velvetd --config node.json
sudo bin/velvetctl status --config node.json
```

This minimal configuration establishes one adjacent Link. It does not provide
multi-hop routing until static routes are configured or Babel is enabled.

For complete A–B–C configurations with an Access prefix on A and a default
exit on C, see the tested [static and dynamic examples](examples/README.md).

## Link configuration

Keys are embedded directly in NodeSpec. `fabric.psk` must be a base64-encoded
32-byte key and is shared by every node in the Fabric. Each node has one local
WireGuard private key, while every Peer entry contains the corresponding remote
public key. `endpoints` may be empty or omitted to wait for inbound WireGuard.

Additional peer fields are optional:

```json
{
  "listen_ports": 51001,
  "link_addresses": ["10.77.0.0/30", "fd77::/126"],
  "persistent_keepalive_seconds": 25,
  "interface_name": "vl-a-b"
}
```

Velvet derives one node-owned IPv6 `/128` on `vv-vfp` from
`fabric.vfp_prefix`. For every Link it also derives a stable local IPv6
link-local control address from the node UUID, effective interface name, and
Fabric PSK. It assigns that address to the dedicated WireGuard interface,
discovers the actual remote address using link-local UDP multicast, and runs
VFP over TCP port 58420. The lower discovered IPv6 address initiates TCP;
neither endpoint configures or predicts the remote control address.

Reserve the required IPv6 `fabric.vfp_prefix` for node discovery. The optional
`node.vfp_address` overrides the derived address with a unique IPv6 host in
that prefix. Extra addresses on `vv-vfp` are removed during reconciliation.

For additional Core destinations, configure `fabric.prefixes` on each routing
node, for example `["10.250.0.0/24", "fd80:abcd::/64"]`. Use canonical non-default
networks disjoint from VFP, Link pools and Domain sources. Registering a range
permits routes within it. It neither assigns an address nor advertises the
whole range. VFP and configured Link pools already participate.

The deployment layer or a service can create a separate dummy and manage
its addresses independently of `velvetd`. For example, on one node:

```sh
sudo ip link add vv-lo type dummy
sudo ip link set vv-lo up
sudo ip address add 10.250.0.1/32 dev vv-lo noprefixroute
sudo ip address add fd80:abcd::1/128 dev vv-lo noprefixroute
```

Managed Babel redistributes usable addresses on `vv-vfp` and `vv-lo` as
individual host routes, subject to prefix policy. Neither interface forms
adjacencies. Services may use Core ranges or loaded Domain source ranges.
On `vv-lo`, each address sets its own origin metric through Linux
`ip address ... metric` (`IFA_RT_PRIORITY`). An omitted metric on a new
address gives zero. Babel skips values above 65534.

For anycast, assign the same host address on multiple nodes. A service can
raise its metric while degraded, then restore it without removing the address
or reloading Fabric. For example, use 2048 during degradation and 1 on recovery.

```sh
sudo ip address replace 10.250.0.53/32 dev vv-lo metric 2048 noprefixroute
sudo ip address replace 10.250.0.53/32 dev vv-lo metric 1 noprefixroute
```

Use a positive recovery metric for both families. Linux can retain the old
IPv6 metric when replacing an address with metric zero. Keep any lease
lifetimes and flags on each replacement. A higher metric lets other nodes
prefer an alternate path. The local node still accepts traffic for the
address. Remove it on failure to allow forwarding to another node.
Taking the interface down or deleting it withdraws its addresses.

With Babel disabled, configure static paths to remote hosts.
Use an explicit source for connections requiring a service
address, for example `ping -I 10.250.0.1 10.250.0.2`. Linux may otherwise choose
an underlay address on either static or learned routes.

UDP ports have three modes: `listen_ports: 0` lets the system choose
(the default), `listen_ports: 42000` fixes one port, and
`listen_ports: [40000, 49999]` selects an inclusive range, not two discrete
ports. Set it on each `peers[]` entry for Static Links and independently under
`dynamic_links` for automatic Links. There is no node-level port setting or
inheritance between these choices. WG, primary probes, auxiliary probes and
observers share reservations; range exhaustion never falls back outside it.
The effective VFP UDP port is excluded from WG allocation; a fixed choice or
single-port range equal to it is invalid. Link-local discovery and liveness
send from their existing VFP listener, with the Link's source address and
interface, rather than allocating another ephemeral UDP port.
The main probe keeps its reservation during the handoff to WG. Existing ports
are preferred during a runtime; Durable records retain their actual nonzero
port across restarts. `velvetctl resolve` shows zero for ports allocated later.

Migration: older versions derived an omitted static listen port from keys.
If another node dials that port, configure its previous actual value explicitly
before upgrading, or configure a fixed listening endpoint on the other side.
An empty endpoint list never starts dynamic discovery for that Static Peer.
This Link/VFP change requires coordinated upgrades of Fabric nodes.

`fabric.link_prefix_v4` and `fabric.link_prefix_v6` are independent optional
infrastructure pools. Configuring one makes Velvet propose a `/30` or `/126`
for that family; configuring both produces a dual-stack numbered Link. With no
Link pools, peers accept an empty proposal and the Link remains unnumbered
apart from its control address. Velvet control traffic and routed traffic do
not require numbered Link addresses.

Numbered Link addresses and the node loopback use `noprefixroute`. Linux
retains local delivery for these addresses, and Velvet installs the explicit
adjacent routes in the shared and applicable Domain tables. The per-Link `fe80::/64` kernel route
supports scoped IPv6 discovery and control traffic on that WireGuard device.

`link_addresses` contains Link network prefixes, not endpoint host addresses.
The lower Node UUID receives the first host and the higher UUID the second. An
explicit `/30` or `/126` requires the corresponding Fabric Link pool, must be
inside it, and replaces only that address family's derived prefix.

Velvet also derives the local interface name, IPv6 node loopback, and
the actual WireGuard per-Link PSK. Explicit optional values replace only their
matching defaults. `fabric.vfp_port` and `node.vfp_address` are optional
overrides. Endpoint candidates are tried in order. If a name cannot be resolved,
Velvet tries the next candidate during the same reconciliation. DNS has a shared
five-second budget per Link and literal addresses remain usable after it expires.
If no configured address resolves, reconciliation reports the failed candidates.
A candidate without a fresh
WireGuard handshake is rotated after a bounded interval, while a successful
handshake retains the working endpoint, including authenticated roaming outside
the configured list. After that endpoint becomes stale, even a single configured
candidate is retried; an empty list still waits for an authenticated inbound peer.

Link-bound VFP/TCP is a short negotiation: OPEN/NODE_STATE and Link-address
agreement, then close. Closing or resetting TCP does not withdraw an established
Link. Each Link sends VFP LINK_PING over its own WG interface every 10 seconds;
a fresh matching LINK_PONG confirms bidirectional reachability and can carry the
current endpoint observation. Unknown, late and duplicate replies are ignored.

After 30 seconds without confirmation, Velvet marks the control session lost
and retries. A committed Link keeps its WG interface, addresses, neighbor
loopback fallback and Babel admission. Static Links continue recovery while
configured. Ordinary Dynamic Links are removed after
`dynamic_links.recovery_timeout_seconds` without confirmation (default 1800,
range 30–604800); retries and process restarts preserve that deadline. Durable
Links retain their existing conditional-exit policy. Committed Links use WG
PersistentKeepalive of 25 seconds unless the static peer explicitly configures
another value. Initial negotiation confirms reachability; subsequent matching
PONGs refresh the control session. Babel detects routing-neighbor loss independently.

An omitted field that Velvet defines as derived still contributes its derived
value to desired state. A setting left to the kernel, such as an omitted route
metric, is neither written nor compared. Keepalive is derived at Link commit. Omitted route
collections are treated as empty Velvet-owned desired state, but omission does
not grant ownership of unrelated kernel objects.

## Core routing

NodeSpec uses `velvet.io/v1alpha3`. The parser accepts only the current schema;
unknown and historical fields are rejected rather than silently interpreted.
For an upgrade from v1alpha2, set the new version, rename
`fabric.loopback_prefix_v6` to `fabric.vfp_prefix` and `node.loopback_address_v6`
to `node.vfp_address`. Move any IPv4 range into `fabric.prefixes` and move the
address out of the NodeSpec onto `vv-lo`. Preserve the UUID to retain the derived
VFP address and let Fabric clean up the old owned `vv-loop`. Before upgrading,
provide early local Access delivery as described below and update Babel to
the compatible revision. `velvetctl resolve` reports `vfp_address` and
`vfp_interface`.

`fabric.routing_table_id` defaults to `20000` and is the node's shared table
for infrastructure and admitted ordinary Access return routes.
`fabric.static_routes` accepts infrastructure destinations within the configured
VFP, Link and additional Core ranges, grouped by the locally named next-hop Peer:

```json
{
  "fabric": {
    "static_routes": {
      "b": ["fd78:1234:5678::3/128", {"prefix": "fd78:1234:5678::4/128", "metric": 10}]
    }
  }
}
```

Each Domain is an independent business routing view. Configure a Domain only
on nodes that participate in its forwarding; an absent/empty `domains` map
participates only in infrastructure. Every participating node needs the same
complete, ordered `source_prefixes`. Access/source prefixes must be nonoverlapping,
unique across Domains, disjoint from infrastructure pools, and cannot contain `/0`.
Exit announcements may overlap, including default routes in several Domains.

```json
{
  "domains": {
    "production": {
      "source_table_id": 20001,
      "source_prefixes": ["10.100.1.0/24", "10.100.2.0/24"],
      "static_routes": {"b": ["10.100.2.0/24", "192.168.20.0/24"]},
      "announcements": ["10.100.1.0/24", "0.0.0.0/0"]
    }
  }
}
```

Policy selectors apply to both address families. The numbers below are
priorities, independent of the chosen table IDs.

| Priority | Selector | Lookup |
| --- | --- | --- |
| 0 | Local host addresses | Kernel local delivery |
| 10000 | Destination in a local Access pool | Access or host delivery rules supplied separately |
| Before 20000 | Optional managed mark | Host selects the Domain table before NAT |
| 20000 | `from` each Domain source prefix | That Domain's `source_table_id` |
| 20010 | `to` each infrastructure or loaded Domain source prefix | Shared `fabric.routing_table_id` |

Fabric owns the last two sets of rules. Unrelated traffic retains its host
policy. All sources of one family within a Domain share the first prefix
as the canonical Babel source and use the same table. Keep that ordering
consistent across nodes.

A destination within the declaring Domain's source ranges is an ordinary
Access return. Other destinations are business routes. This classification
applies to `static_routes` and `announcements`. Static routes stay local.
Announcements publish local Access returns and source-specific business
routes through Babel. Negotiated Link origins are automatic.

The shared table contains infrastructure and ordinary returns admitted by
the Domains loaded on this node. Each Domain table includes all those
same-family paths, including other loaded Domains' returns, directly connected
Link routes and neighbor fallbacks. It also carries its own business routes.
A source-specific path wins over an ordinary path to the same destination in
Babel's selection for that source view. Explicit Domain static routes take
precedence over inherited static routes at equal prefixes. A node outside a
Domain does not admit its returns. Use firewall policy for isolation where
Domains share nodes.

Provide local Access delivery before either Fabric selector, for example a
destination rule at priority 10000 to an Access table or to `main` with
`suppress_prefixlength 0` for a connected LAN. Local Access announcements
create no `throw`. Persistent aggregate `unreachable` routes guard shared
prefixes in every applicable table. A missing local or remote route therefore
cannot use a less-specific Internet exit. Domain tables also have a default
unreachable guard.

Local business announcements retain a Domain `throw` so later host rules can
deliver traffic to an exit. If a local business destination overlaps a shared
range, provide explicit delivery for the affected traffic before the shared
lookup, for example a rule matching the source and destination at priority
20005. A marked ingress with an earlier terminal rule needs local delivery
before that terminal rule. Fabric does not install host exit or NAT policy.

Managed Babel uses `policy.import` and `policy.announce` to limit ordinary
routes to infrastructure and loaded Domain sources, and source-specific
routes to canonical sources. Independent `export.views[].filter` rules
project accepted routes into each table. Membership changes remove revoked
finite paths, although Babel may retain unreachable withdrawal holds.
Fabric owns policy rules (`manage_rules = false`). Babel selects and installs
its dynamic paths without changing the VFP or Babel wire format.

## Host firewall and forwarding

Every Core that can be a next hop needs to forward IPv4 and IPv6 between its
Fabric Links. This includes a bootstrap node with Dynamic Links turned off.
Babel may select a different next hop after a failure or a new adjacency.
The routed VFP exchange that establishes a direct Link must itself be able to
cross the existing path. A working Babel adjacency proves neighbour reachability.
Traffic sourced on the intermediate node exercises its output chain. Testing
its forward chain requires sending a packet through it.

| Traffic | Where to permit it | What needs to pass |
| --- | --- | --- |
| WireGuard and public probes | Underlay input/output on the intended interface | UDP on the static peer ports and the Dynamic-Link probe/listen ports used by this node. Size any inbound range to match the configured listeners. |
| Direct neighbours | Local input/output on each Fabric Link | IPv6 link-local VFP discovery and liveness over UDP, including discovery to `ff02::1`, and VFP negotiation over TCP. With Babel enabled, allow its UDP unicast and multicast traffic (default port 6696, group `ff02::1:6`). Link-local traffic stays on its Link. |
| Routed VFP | Local input/output at the endpoints and forwarding at **every** intermediate Core | Between Fabric node IPv6 loopbacks, allow TCP sessions for negotiation and UDP for admission queries and notifications. Both use `fabric.vfp_port` (default 58420). Keep these listeners reachable only through the Fabric. |
| Routed payload and network errors | Forwarding between Fabric Links | Both directions for the IPv4/IPv6 traffic carried by the node, including ICMP errors such as IPv6 Packet Too Big. A reply can take a different path. |
| Access, LAN and Internet | At the boundary between the Fabric Link and the specific external interface or IPsec policy | Apply the site's permitted sources, destinations and NAT at the Access or exit. Domain source prefixes select routing views. They confer no firewall permission. |

The site owns the host firewall. A Core with dedicated public uplinks can
use this dual-stack nftables policy when **every other interface is trusted
for forwarding**. In this example all public interfaces have names beginning
with `eth`. Choose a pattern that covers the site's public uplinks.

```nft
chain forward_guard {
    type filter hook forward priority filter; policy accept;
    ct state invalid drop
    ct state established,related accept
    iifname "eth*" drop
}
```

Public replies can return to the exit that performed SNAT. Traffic arriving
on an internal interface can take a new next hop, including a newly created
Fabric Link, without a firewall change. This also permits a valid return packet
to traverse a different Core with no state for the original request.
The transit policy needs no list of peer addresses or Domain source prefixes.

Place exceptions for approved public-side forwarding before the uplink drop.
For example, decrypted IPsec Access traffic can retain its public ingress
interface. Match its inbound IPsec security path and its assigned source pool.
On a single-arm router where LAN and upstream share an interface, use the
site's zone, source and mapping rules. Enable `net.ipv4.ip_forward` and
`net.ipv6.conf.all.forwarding` on transit nodes. Where forwarding is required,
Velvet reads these switches before enabling them. A read-only sysctl mount works
when both values are already 1. Grant the process permission to configure the
network and access its state files. The Linux network backend checks operations
directly, so deployments can grant network capabilities separately from UID 0.
Local services and egress NAT
have separate input and postrouting rules.

To verify transit, initiate traffic **between two other nodes** across the
router. For routed VFP, look up the destination loopback using the sender's
loopback and incoming Link (`ip -6 route get DST from SRC iif IN_LINK`).
Observe the same TCP or UDP exchange on the incoming and selected outgoing
Links. At either endpoint, check for a committed Dynamic Link to verify that
the subsequent underlay probes and WireGuard handshake also succeeded.

## Dynamic routing

The `babel` section is optional. When present, `enabled` is required and
`executable` may select an absolute `babel-rs` path:

```json
{
  "babel": {
    "enabled": true,
    "executable": "/usr/local/bin/babel-rs"
  }
}
```

When enabled, `velvetd` computes admitted Links, origins and route filters
from NodeSpec and live Link state. It renders the
[embedded TOML template](internal/babel/babel.toml.tmpl), validates the result
with `babel-rs check` and atomically replaces the generated file. It attaches to
one independent Babel daemon and synchronizes configuration as Links change.
Fabric stopping or losing its control connection does not stop Babel. The
packaged systemd units restart each daemon independently; direct invocation
starts a detached Babel process and can restart it while Fabric is running.
Explicitly disabling Babel stops it before Fabric removes its managed routes.

The integration targets the exact Babel commit in `tests/babel-revision`. Configurations live in
`/var/lib/velvet/<uuid>/babel-rs.toml`; the control socket lives in
`/run/velvet-babel/<uuid>/babel-rs.ctl`. Configured static interfaces and committed
automatic interfaces enter Babel; tentative automatic interfaces do not.
Control-session loss preserves admission; deleting a Link removes admission.
Generated wired cost is 96 and `vv-vfp` origins have metric zero,
leaving the priority gap needed by neighbor fallbacks. Domain announcements
retain their configured metric range. Babel monitors `vv-lo` addresses and
their metrics directly.

Within the same table and prefix, explicit static routes precede finite Babel
routes, then automatic neighbor loopback fallback routes (priority 131008),
then Babel unreachable routes (131070). Link subnet routes keep their existing
priority. This lets Babel route around a broken direct Link without requiring
Fabric to delete the neighbor fallback.
Parallel committed Links to the same neighbor share one fallback output, chosen
by interface name. Each Link retains its own subnet routes. Removing the chosen
Link or revoking its adjacency lets another committed Link take over; control
session loss alone preserves the choice.

Managed routing requires `metric = "address"` support in `[[redistribute]]`,
introduced in [babel-rs 0.8.6](https://github.com/bnkrr/babel-rs/releases/tag/v0.8.6).
CI and the VM wrappers build the exact Babel commit in
[`tests/babel-revision`](tests/babel-revision). This build supports failover
between exits advertising the same prefix, sequence recovery after a crash,
and bounded file logging when Fabric launches Babel directly.
Babel defaults to clear on normal exit and a 240-second startup recovery
window after a crash. It adopts
old owned IPv4/IPv6 routes until fresh routes confirm them or their original
deadline expires; repeated crashes do not renew the deadline. Optional retain
exit is implemented in Babel but Fabric leaves the default clear policy enabled.
Install a compatible Babel build separately. Remote
Babel timers still apply; this is not a guarantee of uninterrupted forwarding.

`babel-rs` uses UDP/6696 and `ff02::1:6` on every managed WireGuard interface.
It owns dynamic routes with protocol `203`; `velvetd` owns static routes and
rules with protocol `201` and adjacent routes with protocol `202`. Static and
dynamic routes share tables, with dynamic priorities placed after the complete
static metric range. Protocol values 201–203 are a Velvet-controlled ownership
namespace and must not be used by unrelated route managers in these tables.
Neither daemon writes learned routes to `main`.

## Dynamic Links

Dynamic Links are optional and require routed reachability between node
loopbacks; Babel is one way to provide that reachability, but the VFP procedure
does not depend on how the route was learned. The initial static Peers also
provide Endpoint Observations used by the baseline inference algorithm:

```json
{
  "dynamic_links": {
    "mode": "active",
    "allow_candidate_prefixes": ["192.0.2.0/24"]
  }
}
```

`active` discovers reachable non-adjacent nodes, proposes Links, and accepts
allowed proposals. `passive` only accepts proposals, while `off` disables both;
omitting the section is equivalent to `off`. The allow-list checks the IP of every remote candidate, including observer
offers. Nodes with Dynamic Links off can still serve bounded observer leases
through their existing Fabric sessions.

For each target, active mode maintains a continuing desire to establish a
Link. Ordinary failures retry with exponential backoff (10 seconds to a
five-minute base, plus 0–25% jitter). A policy rejection pauses proposals;
a separate UDP query budget checks again every five minutes plus jitter.
Versioned allowance updates make retries eligible without resetting backoff.
There is at most one live Attempt per peer, with at most four new routed dials
per second per node. An unavailable Fabric route pauses sends.

Admission uses VFP UDP between Fabric loopbacks, on the VFP port, protected by
the existing Fabric Links. Passive and off nodes keep this receiver: allowed
queries receive an update, denied queries are silent. Changed admission is
also pushed to known peers on effective reload. These are best-effort datagrams,
not a subscription or a global database. Policy replies have a five-second
per-peer cooldown and all policy sends share a 16-datagram budget per discovery
tick (normally once per second).
The bounded peer cache retains unreachable inactive peers for 30 minutes;
reload preserves its decisions and independent retry/query budgets.

The publisher revision is durably advanced before runtime startup/reload in
`/var/lib/velvet/<node-uuid>/dynamic-link-revision`. Preserve this counter with
the node identity. An invalid/unwritable counter prevents startup rather than
publishing an older revision. Receiver caches are in memory; after process
restart an unknown peer can be negotiated again within the local budget.

Each Proposal advertises one observed IP and the newly reserved UDP port. After
an ordinary failure, the next Proposal to that peer prefers an observed IP it
has yet to try in this round. The acceptor replies in the proposed address
family, using a matching observation or the local source address of its route
to the proposed endpoint.
The peers exchange these hints and fresh UDP receive keys over routed VFP.
Each endpoint then runs its own inference over local evidence,
exchanges bounded candidate batches, and sends encrypted one-way public UDP
probes. Observation reports return through Fabric; invalid and replayed probes
receive no response. Failed candidate rounds may actively measure the static
peer first, then other reachable observers. Observers only offer baseline
listeners and never recursively upgrade.

A reciprocal UDP path is handed to kernel WireGuard on the same local port.
The probe reserves a wildcard port across IPv4 and IPv6, matching WG's bind
scope. Packet metadata pins its measured source and restricts observations to
the selected local address; another address/family cannot share the reserved
port. The final close/rebind still fails cleanly if another process takes it.
WG first binds with empty AllowedIPs and keepalive=0; the peers exchange
WG_READY before enabling normal traffic. The Link commits only after the
regular link-local VFP establishment and target identity validation succeed.
No progress, budget exhaustion, control loss or handoff failure cleans tentative
resources and leaves the existing routed path in service. This is a bounded
first NAT traversal implementation, not exhaustive NAT support: arbitrary
random allocation and simultaneous destination-dependent mappings may fall back.

Dynamic interfaces are locally named `vdl-<remote-name>-<uuid-prefix4>` (or
`vdl-<uuid-prefix4>` without a remote name).

Normal shutdown, crashes and reloads retain committed Links. Private receipts
in `/run/velvet/<uuid>/warm-links.json` bind each saved negotiation to the
node identity, boot, namespace and interface generation. Each generation has
one timestamp under `warm-pong/` in the same runtime directory. A confirmed
Pong updates that timestamp. Adopting the interface preserves the original
confirmation deadline. During an upgrade within the same boot, Fabric can
adopt and move a valid receipt from the old persistent directory.
Startup validates per-Link configuration and kernel key material, addresses
and AllowedIPs, then restores management and Babel admission without waiting
for a new PONG. Unrelated configuration changes do not invalidate Links.
Control health is reported separately as `active`; `committed` reports retained
forwarding state. Invalid receipts use ordinary cleanup and discovery and
never recreate missing interfaces. Across a host reboot, static configuration
and Durable agreements provide recovery.

## Durable Links

A healthy Dynamic Link can become Durable without changing its interface.
At least one side must observe its own listening port unchanged externally,
with its own advertised endpoint stable for 30 minutes. A qualifying side
proposes the fixed endpoint set over link-local TCP. If both sides qualify,
both endpoints are fixed. When only one is fixed, the other may change.
There are no bootstrap evidence levels or forced disconnect tests.

Optional `dynamic_links.durable` settings are `soft_limit` (default 2) and
`stable_seconds` (default 1800). Below the soft limit a node may propose
promotion. A recipient also accepts a proposer with no confirmed Durable Links,
so this is a soft limit, not a hard maximum. Saved and pending agreements
reserve capacity, including offline and Static-suppressed records.

Both peers save the same agreement and exchange saved confirmations. A local
record is confirmed only after local durable storage and the peer's confirmation.
An interrupted exchange retains saved recovery data and can retry; it does not
remove a healthy Link. State lives in `<state-dir>/<node-uuid>/durable.json`,
with a version and explicit owner UUID/WireGuard public key. Corrupt or
incompatible state is reported and retained, never silently replaced with an
empty file.
Agreement IDs are UUID strings and public keys use standard WireGuard Base64.
Each record has local and peer sections; either or both may contain the recovery
endpoint fixed by the agreement. The peer's `last_loopback` is a mutable routed
VFP address cache, not part of the agreement or the persistent owner identity.

On startup Durable listeners restore independently of routed VFP. Automatic
recovery uses the fixed endpoints and saved ports. Once another Fabric path is
available, routed checks confirm that the peer still has the agreement and is
ready to receive. Checks run every 10 seconds with a 10-second request budget;
READY remains fresh for 30 seconds. Only 30 continuous minutes of direct
failure with both sides ready invalidate the agreement. Offline or unready
peers clear that timer. TCP reconnect alone does not reset a fresh READY period.
A changed fixed endpoint or an explicitly lost peer agreement invalidates it
immediately. An unchanged healthy Static takes priority over an automatic Link;
its standby Durable record continues to reserve capacity.

`off` invalidates all Dynamic/Durable resources and saved records. Static Peer
configuration remains authoritative. `velvetctl status` reports saved Durable
agreements; `velvetctl durable-delete --config node.json --peer <uuid>` deletes
one locally. A healthy Link can continue as Dynamic, but must complete a fresh
stability interval before another promotion.

## Operations

There is one `velvetd` and one optional managed `babel-rs` process per network
namespace. A per-namespace lock rejects a second `velvetd`. Read status or
request a transactional reload or graceful shutdown through the local control
socket:

```sh
sudo velvetctl status --config node.json
sudo velvetctl reload --config node.json
sudo velvetctl shutdown --config node.json
```

The per-node Unix socket is mode `0600` below `/run/velvet/<uuid>/`. SIGHUP also
loads and validates a complete NodeSpec candidate. An invalid candidate leaves
the active generation running; if starting a valid replacement fails,
`velvetd` starts the previous generation again.

Install the four systemd unit files in `/etc/systemd/system/` and the executable
`velvet-babel-supervisor` in `/usr/libexec/` as shown in the
[installation guide](packaging/README.md). Run `systemctl daemon-reload`, then enable and start
`velvetd.service` and `velvet-recovery.timer`. Install `babel-rs` at the configured
path. Fabric enables and starts `velvet-babel@<uuid>.service` when routing is enabled; do not
start an additional standalone Babel service in that namespace.

Fabric reports systemd readiness after local initialization and uses completed
kernel maintenance to feed a 60-second watchdog. Remote PONG loss and Babel
unavailability do not prevent local readiness. Restart-on-failure preserves
committed resources. A separate timer checks persistent failure episodes,
stops the matching Babel service and removes this instance's kernel resources
when local recovery has failed for 30 minutes. Repeated restarts do not extend
the deadline; one minute of healthy maintenance ends the episode. Intentional
normal stops retain resources and do not start a retirement deadline.

Adjust `--recovery-window` and `--recovery-stable` in the Fabric unit's ExecStart
via a systemd override; adjust restart/watchdog settings there as needed.
If changing the configuration path, update both recovery commands as well.
The cleanup timer uses the recorded identity and tables even when configuration
cannot be loaded, holds the daemon's namespace lock, and preserves persistent
identity/configuration/Durable records. These guarantees require both Link
endpoints to run the updated Fabric behavior.

### Runtime files and logging

Keep `/run` on a volatile filesystem. The last healthy maintenance tick lives
under `/run/velvet/recovery/`. The failure start, stabilization transitions and
cleanup ownership live in `<state-dir>/recovery/`. Both the daemon and the
independent checker must use the same configuration path and state directory.
The default state directory is `/var/lib/velvet`. For a custom systemd state
directory, update the external supervisor and the Babel unit's launch-description
and writable paths. See the [supervisor contract](packaging/README.md#external-babel-supervisor).
Use `velvetd --check --config node.json` to validate NodeSpec and its generated
Babel configuration without starting services or writing persistent state.
Generated Babel configuration
and its launch description are replaced when their contents change. The
manager still checks the live daemon and repairs missing or modified files.

On systemd, use `journalctl -u velvetd.service` and
`journalctl -u velvet-babel@<uuid>.service`. Each service has its own log
stream across Fabric restarts. Retention follows the host's journald policy.
For an independent budget, an administrator can assign the same
`LogNamespace=velvet` to both units, configure `SystemMaxUse=` (persistent)
or `RuntimeMaxUse=` (volatile) in `journald@velvet.conf`, and read that journal
with `journalctl --namespace=velvet`. See the
[journald configuration reference](https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html).

### OpenWrt with procd

Loomplane's `tools/platform/openwrt/` directory provides the transactional OpenWrt installer,
procd scripts and external supervisor. It keeps persistent state under
`/etc/velvet/state` and runtime files in tmpfs. procd captures the Babel
process's stdout and stderr independently of Fabric. Use `logread -e babel-rs`
for its messages. On OpenWrt, `system.@system[0].log_size` sets the shared logd
ring size in KiB.

When velvetd launches Babel directly, it sets `BABEL_RS_LOG_FILE` to
`/run/velvet-babel/<uuid>/babel-rs.log`. Babel owns rotation and keeps its
output across Fabric restarts. Read the current file and its `.1` predecessor
for up to 2 MiB per node in runtime storage. A Babel binary supporting the
file sink is required for this limit. Older binaries (including the published
0.8.2) ignore the environment setting and keep their original stdout/stderr.
An already running Babel picks up this setting at its next launch.

## Development and testing

Run local checks (the Babel supervisor tests launch a test child process and
use local Unix sockets; they do not require an installed Babel binary):

```sh
go vet ./...
go test -race ./...
go test ./internal/vfp/message -run '^$' -fuzz '^FuzzMessageDecode$' -fuzztime=5s -parallel=2
```

Keep inference input/output vectors in `internal/inference`. Runtime tests cover
Evidence storage, reservation cleanup and session identity; new algorithm
profiles can reuse these checks. Add a new network topology when it exercises
new transport or NAT behavior.

The first transport-independent Infer/search implementation is tested against
deterministic NAT models in `internal/linkdiscovery`. These simulations run in
the normal Go test suite and CI. The daemon uses a per-node loop and real
VFP/UDP adapters, which need their own integration coverage. See [algorithm and network testing](tests/README.md)
for coverage, commands, and model limitations.

The privileged Linux E2E suite under `tests/e2e/` creates disposable network
namespaces. It covers adjacent unnumbered Links, static Core reconciliation and
CRUD, and an eight-node, eight-Link, two-Domain topology. The dynamic test first
uses no static multi-hop routes and verifies Babel convergence, then restarts
the same sparse Core with Dynamic Links enabled and requires a complete
eight-node mesh. It checks all node loopbacks, Domain forwarding, route
selection over the new direct Links, child withdrawal/restart, and reload
preservation. The same suite runs in GitHub Actions.
