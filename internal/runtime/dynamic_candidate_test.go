package runtime

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/velvet-fabric/velvet-fabric/internal/vfp/engine"
	"github.com/velvet-fabric/velvet-fabric/internal/vfp/message"
)

func TestDynamicAcceptSelectsSameFamily(t *testing.T) {
	for _, scenario := range []string{"observed", "routed-with-v4-observation", "routed-without-observation"} {
		t.Run(scenario, func(t *testing.T) {
			d, session, proposal := dynamicFixture(t, &runtimeBackend{})
			d.runner.Desired.DynamicLinks.AllowCandidatePrefixes = []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}
			proposal.Endpoint = netip.MustParseAddrPort("[2001:db8:1::2]:54000")
			observed := netip.MustParseAddrPort("[2001:db8:2::11]:61000")
			source := netip.MustParseAddr("2001:db8:3::11")
			target, want := proposal.Endpoint, source
			switch scenario {
			case "observed":
				if err := d.setEvidence("vl-ipv6", 51001, observed); err != nil {
					t.Fatal(err)
				}
				target, want = netip.AddrPortFrom(observed.Addr(), 1), observed.Addr()
			case "routed-without-observation":
				d.evidence = nil
			}
			var lookups []netip.AddrPort
			d.probeSource = func(endpoint netip.AddrPort) (netip.Addr, error) {
				lookups = append(lookups, endpoint)
				return source, nil
			}
			attempt := d.prepareInbound(session, proposal)
			if attempt == nil {
				t.Fatal("failed to prepare same-family Accept")
			}
			if len(lookups) != 1 || lookups[0] != target {
				t.Fatalf("route source lookups = %v, want [%s]", lookups, target)
			}
			accept := dynamicLinkMessage(message.DynamicLinkAccept, attempt)
			if accept.Endpoint != netip.AddrPortFrom(want, 53000) || attempt.udp.primary.Endpoint() != netip.AddrPortFrom(source, 53000) {
				t.Fatalf("Accept endpoint = %s, local socket = %s", accept.Endpoint, attempt.udp.primary.Endpoint())
			}
		})
	}
}

func TestDynamicNoSameFamilyHintSendsOrdinaryDecline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		backend := &runtimeBackend{}
		d, peer, proposal := dynamicFixture(t, backend)
		d.policyRevision = 42
		d.runner.Desired.DynamicLinks.AllowCandidatePrefixes = []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}
		proposal.Endpoint = netip.MustParseAddrPort("[2001:db8::2]:54000")
		d.probeSource = func(netip.AddrPort) (netip.Addr, error) { return netip.Addr{}, errors.New("no IPv6 route") }

		localConn, remoteConn := net.Pipe()
		pool := netip.MustParsePrefix("fd00::/64")
		received := make(chan message.Message, 1)
		local := engine.New(engine.Config{
			Context: engine.RoutedSession, LocalUID: message.UID{UUID: d.runner.Desired.UUID},
			LocalLoopbackV6: netip.MustParseAddr("fd00::1"), LoopbackPoolV6: pool,
			OperationalMessage: d.handleRoutedMessage,
		})
		remote := engine.New(engine.Config{
			Context: engine.RoutedSession, LocalUID: peer.RemoteUID,
			LocalLoopbackV6: peer.RemoteLoopbackV6, LoopbackPoolV6: pool,
			Operational: func(s *engine.Session) error { return s.Send(proposal) },
			OperationalMessage: func(_ *engine.Session, m message.Message) error {
				received <- m
				return nil
			},
		})
		d.workers.Go(func() { _ = local.Run(d.ctx, localConn) })
		d.workers.Go(func() { _ = remote.Run(d.ctx, remoteConn) })
		decline := <-received
		synctest.Wait()
		if decline.Type != message.DynamicLinkDecline || decline.OperationID != proposal.OperationID || decline.DeclineReason != message.DeclineOrdinary || decline.Policy != nil {
			t.Fatalf("unexpected response: %+v", decline)
		}
		if backend.prepared != 0 || len(d.attempts) != 0 {
			t.Fatal("ordinary decline created a reservation")
		}
	})
}

func TestDynamicProposalRotatesIPsPerPeer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, session, _ := dynamicFixture(t, &runtimeBackend{})
		v4 := netip.MustParseAddr("192.0.2.1")
		v6 := netip.MustParseAddr("2001:db8::1")
		otherV4 := netip.MustParseAddr("192.0.2.3")
		for _, observation := range []struct{ link, endpoint string }{
			{"vl-duplicate", "192.0.2.1:62001"},
			{"vl-v6", "[2001:db8::1]:62002"},
			{"vl-other", "192.0.2.3:62003"},
		} {
			if err := d.setEvidence(observation.link, 51001, netip.MustParseAddrPort(observation.endpoint)); err != nil {
				t.Fatal(err)
			}
		}
		d.probeSource = func(endpoint netip.AddrPort) (netip.Addr, error) { return endpoint.Addr(), nil }

		prepare := func(peer *engine.Session, want netip.Addr) *dynamicAttempt {
			t.Helper()
			attempt, err := d.prepareOutbound(peer)
			if err != nil || attempt == nil {
				t.Fatalf("prepare %s: %v, %v", peer.RemoteUID.UUID, attempt, err)
			}
			if attempt.candidate != netip.AddrPortFrom(want, 53000) {
				t.Fatalf("candidate for %s = %s, want IP %s at reserved port", peer.RemoteUID.UUID, attempt.candidate, want)
			}
			return attempt
		}
		old := prepare(session, v4)
		d.handleDecline(session, message.Message{OperationID: old.operationID, DeclineReason: message.DeclineOrdinary})
		time.Sleep(dynamicResponseTimeout)
		synctest.Wait()

		other := &engine.Session{Context: d.ctx, RemoteUID: message.UID{UUID: uuid.New(), Name: "other"}, RemoteLoopbackV6: netip.MustParseAddr("fd00::3")}
		d.failAttempt(prepare(other, v4), "response timeout", dynamicProposing)

		next := prepare(session, v6)
		d.failAttempt(old, "stale response timeout", dynamicProposing)
		d.failAttempt(next, "response timeout", dynamicProposing)
		next = prepare(session, otherV4)
		d.handleDecline(session, message.Message{OperationID: next.operationID, DeclineReason: message.DeclinePolicy})
		time.Sleep(dynamicResponseTimeout)
		synctest.Wait()

		next = prepare(session, otherV4)
		d.failAttempt(next, "response timeout", dynamicProposing)
		d.failAttempt(prepare(session, v4), "response timeout", dynamicProposing)
		next = prepare(session, v6)
		d.mu.Lock()
		d.commitAttemptLocked(next)
		d.mu.Unlock()
		d.failAttempt(next, "recovery expired", dynamicUp)
		d.failAttempt(prepare(session, v4), "response timeout", dynamicProposing)
		prepare(other, v6)
	})
}

func TestDynamicProposalSkipsUnroutableIPAndRetriesSingleCandidate(t *testing.T) {
	d, session, _ := dynamicFixture(t, &runtimeBackend{})
	reachable := netip.MustParseAddr("2001:db8::1")
	if err := d.setEvidence("vl-reachable", 51002, netip.AddrPortFrom(reachable, 62000)); err != nil {
		t.Fatal(err)
	}
	d.probeSource = func(endpoint netip.AddrPort) (netip.Addr, error) {
		if endpoint.Addr().Is4() {
			return netip.Addr{}, errors.New("no IPv4 route")
		}
		return reachable, nil
	}
	for range 2 {
		a, err := d.prepareOutbound(session)
		if err != nil || a == nil || a.candidate.Addr() != reachable {
			t.Fatalf("prepare with one routable IP = %v, %v", a, err)
		}
		d.failAttempt(a, "response timeout", dynamicProposing)
	}
}

func TestDynamicSimultaneousProposalDoesNotConsumeCandidate(t *testing.T) {
	for _, scenario := range []string{"proposal-crosses-decline", "decline-arrives-first"} {
		t.Run(scenario, func(t *testing.T) {
			d, session, proposal := dynamicFixture(t, &runtimeBackend{})
			nextIP := netip.MustParseAddr("192.0.2.3")
			if err := d.setEvidence("vl-other", 51001, netip.AddrPortFrom(nextIP, 62001)); err != nil {
				t.Fatal(err)
			}
			outbound, err := d.prepareOutbound(session)
			if err != nil || outbound == nil {
				t.Fatalf("prepare outbound: %v, %v", outbound, err)
			}
			if scenario == "decline-arrives-first" {
				d.handleDecline(session, message.Message{OperationID: outbound.operationID, DeclineReason: message.DeclineOrdinary})
			}
			inbound := d.prepareInbound(session, proposal)
			if inbound == nil || inbound.plan.ListenPort != outbound.plan.ListenPort {
				t.Fatal("winning proposal did not reuse the reservation")
			}
			d.failAttempt(outbound, "late response timeout", dynamicProposing)
			d.failAttempt(inbound, "failed to discover path", dynamicProbing)
			next, err := d.prepareOutbound(session)
			if err != nil || next == nil || next.candidate.Addr() != outbound.candidate.Addr() {
				t.Fatalf("superseded proposal consumed its candidate: %v, %v", next, err)
			}
		})
	}
}

func TestDynamicMismatchedAcceptCleansUpAndRotates(t *testing.T) {
	backend := &runtimeBackend{}
	d, session, accept := dynamicFixture(t, backend)
	d.runner.Desired.DynamicLinks.AllowCandidatePrefixes = append(d.runner.Desired.DynamicLinks.AllowCandidatePrefixes, netip.MustParsePrefix("2001:db8::/32"))
	nextIP := netip.MustParseAddr("2001:db8::1")
	if err := d.setEvidence("vl-v6", 51001, netip.AddrPortFrom(nextIP, 62001)); err != nil {
		t.Fatal(err)
	}
	d.probeSource = func(endpoint netip.AddrPort) (netip.Addr, error) { return endpoint.Addr(), nil }
	a, err := d.prepareOutbound(session)
	if err != nil || a == nil || !a.candidate.Addr().Is4() {
		t.Fatalf("prepare first outbound: %v, %v", a, err)
	}
	reserved := a.udp.primary.Endpoint().Port()
	accept.Type = message.DynamicLinkAccept
	accept.OperationID = a.operationID
	accept.Endpoint = netip.MustParseAddrPort("[2001:db8::2]:54000")
	if err = d.handleAccept(session, accept); err != nil {
		t.Fatal(err)
	}
	if a.state != dynamicStopped || a.udp.ctx.Err() == nil || a.udp.remoteEndpoint.IsValid() || a.cancel != nil || len(d.attempts) != 0 || len(backend.removed) != 1 || backend.configured != 0 {
		t.Fatal("mismatched Accept reached probing or retained tentative resources")
	}
	next, err := d.prepareOutbound(session)
	if err != nil || next == nil || next.candidate != netip.AddrPortFrom(nextIP, reserved) {
		t.Fatalf("prepare second outbound: %v, %v", next, err)
	}
	if err := d.setEvidence("vl-v6", 51002, netip.MustParseAddrPort("[2001:db8::3]:62002")); err != nil {
		t.Fatal(err)
	}
	proposal := dynamicLinkMessage(message.DynamicLinkPropose, next)
	if proposal.Endpoint != netip.AddrPortFrom(nextIP, next.udp.primary.Endpoint().Port()) {
		t.Fatalf("Proposal changed after updating its observation: %s", proposal.Endpoint)
	}
}

func TestDynamicObservedHintBindsAssignedAddress(t *testing.T) {
	d, session, _ := dynamicFixture(t, &runtimeBackend{})
	primary := netip.MustParseAddr("192.0.2.11")
	secondary := netip.MustParseAddr("192.0.2.51")
	translated := netip.MustParseAddr("192.0.2.61")
	d.interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{
			&net.IPNet{IP: primary.AsSlice(), Mask: net.CIDRMask(24, 32)},
			&net.IPNet{IP: secondary.AsSlice(), Mask: net.CIDRMask(24, 32)},
		}, nil
	}
	var lookups []netip.Addr
	d.probeSource = func(endpoint netip.AddrPort) (netip.Addr, error) {
		lookups = append(lookups, endpoint.Addr())
		return primary, nil
	}
	for _, tc := range []struct{ observed, source netip.Addr }{{secondary, secondary}, {translated, primary}} {
		if err := d.setEvidence("vl-seed", 51000, netip.AddrPortFrom(tc.observed, 62000)); err != nil {
			t.Fatal(err)
		}
		a, err := d.prepareOutbound(session)
		if err != nil || a == nil {
			t.Fatalf("prepare for %s: %v, %v", tc.observed, a, err)
		}
		if a.candidate != netip.AddrPortFrom(tc.observed, 53000) || a.udp.primary.Endpoint() != netip.AddrPortFrom(tc.source, 53000) {
			t.Fatalf("candidate = %s, probe socket = %s, want %s and %s at reserved port", a.candidate, a.udp.primary.Endpoint(), tc.observed, tc.source)
		}
		d.failAttempt(a, "response timeout", dynamicProposing)
	}
	if len(lookups) != 1 || lookups[0] != translated {
		t.Fatalf("route lookups for observations = %v, want [%s]", lookups, translated)
	}
}
