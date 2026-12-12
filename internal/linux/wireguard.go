//go:build linux

package linux

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/velvet-fabric/velvet-fabric/internal/reconcile"
	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type endpointAttempt struct {
	index         int
	since         time.Time
	lastHandshake time.Time
}

func (b *Backend) applyBootstrapLink(ctx context.Context, client *wgctrl.Client, desired reconcile.LinkPlan) error {
	device, err := ensureOwnedWireGuardInterface(desired.InterfaceName, desired.OwnerAlias)
	if err != nil {
		return err
	}
	if err := reconcileBootstrapAddress(device, desired.BootstrapAddress); err != nil {
		return fmt.Errorf("assign bootstrap address: %w", err)
	}
	if desired.WaitingPort {
		return netlink.LinkSetDown(device)
	}
	if err := netlink.LinkSetUp(device); err != nil {
		return fmt.Errorf("set interface up: %w", err)
	}
	current, err := client.Device(desired.InterfaceName)
	if err != nil {
		return fmt.Errorf("read current WireGuard device: %w", err)
	}
	peers := stalePeerRemovals(current.Peers, desired.PeerPublicKey)
	endpoint, err := b.bootstrapEndpoint(ctx, desired, current)
	if err != nil {
		return err
	}
	peer := wgtypes.PeerConfig{
		PublicKey: desired.PeerPublicKey, PresharedKey: &desired.PresharedKey, Endpoint: endpoint,
		ReplaceAllowedIPs: true, AllowedIPs: defaultAllowedIPs(), PersistentKeepaliveInterval: desired.Keepalive,
	}
	peers = append(peers, peer)
	privateKey, listenPort := desired.PrivateKey, desired.ListenPort
	if listenPort == 0 && current.ListenPort != 0 {
		listenPort = current.ListenPort
	}
	config := wgtypes.Config{PrivateKey: &privateKey, ListenPort: &listenPort, Peers: peers}
	if err := client.ConfigureDevice(desired.InterfaceName, config); err != nil {
		return fmt.Errorf("configure WireGuard device: %w", err)
	}
	return nil
}

func stalePeerRemovals(peers []wgtypes.Peer, wanted wgtypes.Key) []wgtypes.PeerConfig {
	result := make([]wgtypes.PeerConfig, 0, len(peers))
	for _, peer := range peers {
		if peer.PublicKey != wanted {
			result = append(result, wgtypes.PeerConfig{PublicKey: peer.PublicKey, Remove: true})
		}
	}
	return result
}

// Bound DNS across the whole candidate pass. Literal addresses remain usable
// even when a resolver has exhausted the budget.
func resolveBootstrap(ctx context.Context, raw string, remaining int) (*net.UDPAddr, error) {
	if addr, err := netip.ParseAddrPort(raw); err == nil {
		return net.UDPAddrFromAddrPort(addr), nil
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		return nil, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, err
	}
	// Leave time for subsequent names even when the first resolver stalls.
	if deadline, ok := ctx.Deadline(); ok && remaining > 1 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Until(deadline)/time.Duration(remaining))
		defer cancel()
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, errors.New("no addresses")
	}
	// Preserve ResolveUDPAddr's IPv4 preference for a dual-stack name.
	addr := addrs[0]
	for _, a := range addrs {
		if a.Unmap().Is4() {
			addr = a.Unmap()
			break
		}
	}
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, uint16(n))), nil
}

func (b *Backend) bootstrapEndpoint(ctx context.Context, desired reconcile.LinkPlan, current *wgtypes.Device) (*net.UDPAddr, error) {
	dns, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	first, change := b.endpointChoice(dns, desired, current)
	if !change {
		return nil, ctx.Err()
	}
	var failures []error
	for offset := range desired.Endpoints {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		i := (first + offset) % len(desired.Endpoints)
		raw := desired.Endpoints[i]
		ep, err := resolveBootstrap(dns, raw, len(desired.Endpoints)-offset)
		if err != nil {
			failures = append(failures, fmt.Errorf("resolve endpoint %q: %w", raw, err))
			continue
		}
		if i != first {
			b.mu.Lock()
			attempt := b.attempts[desired.InterfaceName]
			attempt.index = i
			attempt.since = time.Now()
			b.attempts[desired.InterfaceName] = attempt
			b.mu.Unlock()
		}
		return ep, ctx.Err()
	}
	return nil, errors.Join(failures...)
}

func (b *Backend) endpointChoice(ctx context.Context, desired reconcile.LinkPlan, current *wgtypes.Device) (int, bool) {
	if len(desired.Endpoints) == 0 {
		return 0, false
	}
	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	attempt, exists := b.attempts[desired.InterfaceName]
	var peer *wgtypes.Peer
	if len(current.Peers) == 1 && current.Peers[0].PublicKey == desired.PeerPublicKey {
		peer = &current.Peers[0]
	}
	changeEndpoint := peer == nil || peer.Endpoint == nil
	if !exists || attempt.index >= len(desired.Endpoints) {
		attempt = endpointAttempt{since: now}
		if peer != nil && peer.Endpoint != nil {
			matched := false
			for index, raw := range desired.Endpoints {
				resolved, err := resolveBootstrap(ctx, raw, len(desired.Endpoints)-index)
				if err == nil && resolved.String() == peer.Endpoint.String() {
					attempt.index = index
					matched = true
					break
				}
			}
			// A fresh endpoint outside the configured list may be authenticated
			// WireGuard roaming. Preserve it across reconciliation.
			if !matched {
				changeEndpoint = endpointStale(peer.LastHandshakeTime, now, desired.Keepalive)
			}
		}
	}
	if peer != nil && peer.LastHandshakeTime.After(attempt.lastHandshake) {
		attempt.lastHandshake = peer.LastHandshakeTime
		attempt.since = now
	}
	// Even a sole configured endpoint must be retried after stale roaming.
	// Otherwise an authenticated move outside the list can strand this Link.
	if now.Sub(attempt.since) >= 15*time.Second && endpointStale(attempt.lastHandshake, now, desired.Keepalive) {
		attempt.index = (attempt.index + 1) % len(desired.Endpoints)
		attempt.since = now
		changeEndpoint = true
	}
	b.attempts[desired.InterfaceName] = attempt
	return attempt.index, changeEndpoint
}

func endpointStale(handshake, now time.Time, keepalive *time.Duration) bool {
	threshold := 3 * time.Minute
	if keepalive != nil && *keepalive*3 > threshold {
		threshold = *keepalive * 3
	}
	return handshake.IsZero() || now.Sub(handshake) >= threshold
}

func verifyBootstrapLink(client *wgctrl.Client, desired reconcile.LinkPlan) error {
	device, err := netlink.LinkByName(desired.InterfaceName)
	if err != nil {
		return fmt.Errorf("look up interface: %w", err)
	}
	if device.Type() != "wireguard" || device.Attrs().Alias != desired.OwnerAlias {
		return errors.New("interface type or ownership does not match")
	}
	if desired.WaitingPort {
		return nil
	}
	if device.Attrs().Flags&net.FlagUp == 0 {
		return errors.New("interface is down")
	}
	addresses, err := netlink.AddrList(device, netlink.FAMILY_V6)
	if err != nil || !addressPresent(addresses, desired.BootstrapAddress) {
		return errors.New("bootstrap address is missing")
	}
	wgDevice, err := client.Device(desired.InterfaceName)
	if err != nil {
		return fmt.Errorf("read WireGuard device: %w", err)
	}
	if wgDevice.PublicKey != desired.PrivateKey.PublicKey() || (desired.ListenPort != 0 && wgDevice.ListenPort != desired.ListenPort) {
		return errors.New("WireGuard local configuration does not match")
	}
	if len(wgDevice.Peers) != 1 || wgDevice.Peers[0].PublicKey != desired.PeerPublicKey || wgDevice.Peers[0].PresharedKey != desired.PresharedKey {
		return errors.New("WireGuard peer key material does not match")
	}
	if desired.Keepalive != nil && wgDevice.Peers[0].PersistentKeepaliveInterval != *desired.Keepalive {
		return errors.New("WireGuard persistent keepalive does not match")
	}
	return nil
}

func defaultAllowedIPs() []net.IPNet {
	return []net.IPNet{
		*prefixIPNet(netip.MustParsePrefix("0.0.0.0/0")),
		*prefixIPNet(netip.MustParsePrefix("::/0")),
	}
}

func (b *Backend) KeepLinkAlive(ctx context.Context, plan reconcile.LinkPlan) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b.kernelMu.Lock()
	defer b.kernelMu.Unlock()
	device, err := netlink.LinkByName(plan.InterfaceName)
	if err != nil {
		return err
	}
	if !isExactlyOwnedWireGuardInterface(device, plan.OwnerAlias) {
		return fmt.Errorf("interface %q is not owned by Link %q", plan.InterfaceName, plan.OwnerAlias)
	}
	interval := reconcile.DefaultKeepalive
	if plan.Keepalive != nil {
		interval = *plan.Keepalive
	}
	client, err := wgctrl.New()
	if err != nil {
		return err
	}
	defer client.Close()
	return client.ConfigureDevice(plan.InterfaceName, wgtypes.Config{Peers: []wgtypes.PeerConfig{{PublicKey: plan.PeerPublicKey, UpdateOnly: true, PersistentKeepaliveInterval: &interval}}})
}
