package runtime

import "net/netip"

// initialHint pairs the advertised IP with the source of the tentative socket.
type initialHint struct {
	ip     netip.Addr
	source netip.Addr
}

func candidateIP(ip netip.Addr) bool {
	return ip.Zone() == "" && !ip.Is4In6() && (ip.IsGlobalUnicast() || ip.IsLoopback())
}

// Bind directly to an observed address assigned locally. A route lookup to
// a secondary address can select the primary address instead. For a NAT
// observation, keep the observed IP and resolve the bind source separately.
func (d *dynamicLinkEngine) observedHint(ip netip.Addr) (initialHint, bool) {
	addresses, err := d.interfaceAddrs()
	if err == nil {
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err == nil && prefix.Addr().Unmap() == ip {
				return initialHint{ip: ip, source: ip}, true
			}
		}
	}
	source, err := d.probeSource(netip.AddrPortFrom(ip, 1))
	if err != nil || !candidateIP(source) || source.Is4() != ip.Is4() {
		return initialHint{}, false
	}
	return initialHint{ip: ip, source: source}, true
}

// outboundHintLocked uses stable Evidence order within each round. A missing
// route skips the observation for this Proposal. Trim old IPs so churn in the
// Evidence store cannot accumulate retry history.
func (d *dynamicLinkEngine) outboundHintLocked(target *dynamicTarget) (initialHint, bool) {
	seen := make(map[netip.Addr]struct{}, len(d.evidence))
	var candidates []netip.Addr
	for _, evidence := range d.evidence {
		ip := evidence.ObservedEndpoint.Addr().Unmap()
		if _, present := seen[ip]; present || !evidence.Valid() || !candidateIP(ip) {
			continue
		}
		seen[ip] = struct{}{}
		candidates = append(candidates, ip)
	}
	for ip := range target.failedIPs {
		if _, present := seen[ip]; !present {
			delete(target.failedIPs, ip)
		}
	}
	for _, ip := range candidates {
		if _, tried := target.failedIPs[ip]; !tried {
			if hint, ok := d.observedHint(ip); ok {
				return hint, true
			}
		}
	}
	for _, ip := range candidates {
		if _, tried := target.failedIPs[ip]; tried {
			if hint, ok := d.observedHint(ip); ok {
				clear(target.failedIPs)
				return hint, true
			}
		}
	}
	return initialHint{}, false
}

func (d *dynamicLinkEngine) inboundHintLocked(peer netip.AddrPort, retiringLink string) (initialHint, bool) {
	for _, evidence := range d.evidence {
		ip := evidence.ObservedEndpoint.Addr().Unmap()
		if evidence.Link != retiringLink && evidence.Valid() && candidateIP(ip) && ip.Is4() == peer.Addr().Is4() {
			if hint, ok := d.observedHint(ip); ok {
				return hint, true
			}
		}
	}
	// Source resolves the path to the admitted Candidate without sending a
	// packet. The route-selected address is also the socket's bind address.
	source, err := d.probeSource(peer)
	if err != nil || !source.IsGlobalUnicast() || !candidateIP(source) || source.Is4() != peer.Addr().Is4() {
		return initialHint{}, false
	}
	return initialHint{ip: source, source: source}, true
}

func (t *dynamicTarget) recordFailedIP(ip netip.Addr) {
	if !ip.IsValid() {
		return
	}
	if t.failedIPs == nil {
		t.failedIPs = make(map[netip.Addr]struct{})
	}
	t.failedIPs[ip] = struct{}{}
}
