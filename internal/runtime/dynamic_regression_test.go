package runtime

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/velvet-fabric/velvet-fabric/internal/inference"
	"github.com/velvet-fabric/velvet-fabric/internal/linkdiscovery"
	"github.com/velvet-fabric/velvet-fabric/internal/reconcile"
	"github.com/velvet-fabric/velvet-fabric/internal/spec"
	"github.com/velvet-fabric/velvet-fabric/internal/vfp/engine"
	"github.com/velvet-fabric/velvet-fabric/internal/vfp/message"
	"github.com/velvet-fabric/velvet-fabric/internal/vfp/probe"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func dynamicFixture(t *testing.T, backend *runtimeBackend) (*dynamicLinkEngine, *engine.Session, message.Message) {
	t.Helper()
	local := uuid.MustParse("30000000-0000-4000-8000-000000000003")
	remote := uuid.MustParse("20000000-0000-4000-8000-000000000002")
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peerKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	runner := &Runner{
		Desired: &reconcile.DesiredState{
			UUID: local, PrivateKey: key, FabricPSK: make([]byte, 32),
			DynamicLinks: &reconcile.DynamicLinksPlan{Mode: spec.DynamicLinksActive, AllowCandidatePrefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}},
		},
		Reconciler: reconcile.New(backend), states: make(map[string]materializedState),
	}
	d := newDynamicLinkEngine(runner)
	runner.dynamic = d
	d.interfaceAddrs = func() ([]net.Addr, error) { return nil, nil }
	d.probeSource = func(netip.AddrPort) (netip.Addr, error) { return netip.MustParseAddr("127.0.0.1"), nil }
	d.listenProbe = func(_ context.Context, local netip.AddrPort, _ *probe.Receiver, _ func(probe.Received)) (probeSocket, error) {
		if local.Port() == 0 {
			local = netip.AddrPortFrom(local.Addr(), 53000)
		}
		return &fakeProbeSocket{local: local}, nil
	}
	d.ctx, d.cancel = context.WithCancel(context.Background())
	t.Cleanup(d.stop)
	if err := d.setEvidence("vl-seed", 51000, netip.MustParseAddrPort("192.0.2.1:62000")); err != nil {
		t.Fatal(err)
	}
	session := &engine.Session{Context: d.ctx, RemoteUID: message.UID{UUID: remote, Name: "peer"}, RemoteLoopbackV6: netip.MustParseAddr("fd00::2")}
	proposal := message.Message{ProbeKey: [32]byte{1}, Type: message.DynamicLinkPropose, OperationID: [16]byte{2}, WGPublicKey: [32]byte(peerKey.PublicKey()), Endpoint: netip.MustParseAddrPort("192.0.2.2:54000")}
	return d, session, proposal
}

func TestDynamicCommitValidatesBeforeMaterialization(t *testing.T) {
	for _, scenario := range []string{"wrong-node", "superseded", "cancelled", "stopped", "preparing", "proposing", "materialize-failed", "valid", "recovering"} {
		t.Run(scenario, func(t *testing.T) {
			backend := &runtimeBackend{}
			d, session, proposal := dynamicFixture(t, backend)
			attempt := d.prepareInbound(session, proposal)
			if attempt == nil {
				t.Fatal("inbound preparation failed")
			}
			attempt.state = dynamicAttempting
			result := engine.Result{RemoteUID: session.RemoteUID, RemoteLoopbackV6: session.RemoteLoopbackV6}
			ctx, cancel := context.WithCancel(d.ctx)
			defer cancel()
			attempt.cancel = cancel
			switch scenario {
			case "wrong-node":
				result.RemoteUID.UUID = uuid.New()
			case "superseded":
				replacement := *attempt
				d.attempts[attempt.remote] = &replacement
			case "cancelled":
				cancel()
			case "stopped":
				d.stopped = true
			case "proposing":
				attempt.state = dynamicProposing
			case "preparing":
				attempt.state = dynamicPreparing
			case "recovering":
				attempt.state = dynamicRecovering
			case "materialize-failed":
				backend.materializeErr = errors.New("kernel failure")
			}
			var recovered bool
			d.runner.Log = func(event Event) {
				if event.Event == "velvet-dynamic-link" && event.Status == "recovered" {
					recovered = true
				}
			}
			err := d.commitLink(ctx, attempt, result)
			if scenario == "valid" || scenario == "recovering" {
				if recovered != (scenario == "recovering") {
					t.Fatal("incorrect recovery notification")
				}
				if err != nil || attempt.state != dynamicUp || len(d.runner.states) != 1 || backend.materialized != 1 {
					t.Fatalf("valid commit: err=%v state=%v calls=%d", err, attempt.state, backend.materialized)
				}
				return
			}
			if err == nil || attempt.state == dynamicUp || len(d.runner.states) != 0 {
				t.Fatalf("invalid commit changed state: err=%v state=%v", err, attempt.state)
			}
			if scenario != "materialize-failed" && backend.materialized != 0 {
				t.Fatal("invalid commit reached kernel materialization")
			}
			if scenario == "wrong-node" || scenario == "materialize-failed" {
				if attempt.state != dynamicStopped || len(d.attempts) != 0 || len(backend.removed) != 1 || ctx.Err() == nil {
					t.Fatal("failed commit did not stop and clean the Attempt")
				}
				calls := backend.materialized
				if err := d.commitLink(d.ctx, attempt, result); err == nil || backend.materialized != calls || len(backend.removed) != 1 {
					t.Fatal("late commit restarted a failed Attempt")
				}
			} else if len(backend.removed) != 0 {
				t.Fatal("stale commit removed a current reservation")
			}
		})
	}
}

func TestDynamicDeclineThenWinningProposalReusesReservation(t *testing.T) {
	backend := &runtimeBackend{}
	d, session, proposal := dynamicFixture(t, backend)
	old, err := d.prepareOutbound(session)
	if err != nil || old == nil || old.candidate.Port() != 53000 {
		t.Fatalf("outbound: %v, %v", old, err)
	}
	d.handleDecline(session, message.Message{OperationID: old.operationID})
	next := d.prepareInbound(session, proposal)
	if next == nil || backend.prepared != 1 || next.plan.ListenPort != old.plan.ListenPort || next.candidate.Port() != uint16(old.plan.ListenPort) {
		t.Fatalf("reservation was replaced: next=%v prepares=%d", next, backend.prepared)
	}
	if len(d.pendingCleanups) != 0 || len(backend.removed) != 0 {
		t.Fatal("winning Proposal retained a stale cleanup")
	}
}

func TestDynamicAcceptedAttemptCannotBeSuperseded(t *testing.T) {
	d, session, proposal := dynamicFixture(t, &runtimeBackend{})
	old, err := d.prepareOutbound(session)
	if err != nil || old == nil {
		t.Fatal("outbound preparation failed")
	}
	old.state = dynamicAttempting
	if next := d.prepareInbound(session, proposal); next != nil || d.attempts[old.remote] != old {
		t.Fatal("a new Proposal superseded an already accepted Attempt")
	}
}

// A cold peer has no old WG receiver. Its fresh routed Proposal must not wait
// for the survivor's 30-minute ordinary Dynamic retention deadline.
func TestDynamicRecoveringAcceptsFreshProposal(t *testing.T) {
	backend := &runtimeBackend{}
	d, session, proposal := dynamicFixture(t, backend)
	old := d.prepareInbound(session, proposal)
	old.state = dynamicRecovering
	oldCtx, cancel := context.WithCancel(d.ctx)
	old.cancel = cancel
	d.runner.states[old.plan.InterfaceName] = materializedState{desired: old.plan, remote: old.remote, dynamic: true, committed: true, lastPong: time.Now().Add(-time.Minute)}
	proposal.OperationID = [16]byte{3}
	next := d.prepareInbound(session, proposal)
	if next == nil {
		t.Fatal("fresh Proposal blocked by retained recovering Link")
	}
	if oldCtx.Err() == nil || old.state != dynamicStopped || next.plan.OwnerAlias == old.plan.OwnerAlias {
		t.Fatal("replacement did not retire the old generation")
	}
	if len(backend.removed) != 1 || backend.removed[0].OwnerAlias != old.plan.OwnerAlias || backend.prepared != 2 {
		t.Fatal("old kernel generation was not removed before preparing a fresh Link")
	}
	if _, ok := d.runner.states[next.plan.InterfaceName]; ok {
		t.Fatal("new attempt inherited committed state")
	}
	next.state = dynamicAttempting
	nextCtx, nextCancel := context.WithCancel(d.ctx)
	defer nextCancel()
	next.cancel = nextCancel
	result := engine.Result{RemoteUID: session.RemoteUID, RemoteLoopbackV6: session.RemoteLoopbackV6}
	if err := d.commitLink(nextCtx, next, result); err != nil {
		t.Fatal(err)
	}
	// Superseded callbacks must neither cancel nor withdraw the replacement.
	d.expireConnectivity(old, oldCtx, old.deadlineEpoch)
	d.failAttempt(old, "late old failure", dynamicRecovering, dynamicStopped)
	if err := d.commitLink(oldCtx, old, result); err == nil {
		t.Fatal("old commit was accepted")
	}
	d.runner.markLinkLost(old.plan)
	if nextCtx.Err() != nil || !d.runner.hasDirectLink(next.remote) || len(backend.removed) != 1 {
		t.Fatal("old callback damaged the replacement")
	}
}

type recoveryCleanupBackend struct {
	*runtimeBackend
	fail bool
}

func (b *recoveryCleanupBackend) RemoveDynamic(ctx context.Context, plan reconcile.LinkPlan) error {
	if b.fail {
		return errors.New("injected kernel cleanup failure")
	}
	return b.runtimeBackend.RemoveDynamic(ctx, plan)
}

func TestDynamicRecoveryReplacementWaitsForKernelCleanup(t *testing.T) {
	backend := &runtimeBackend{}
	d, session, proposal := dynamicFixture(t, backend)
	old := d.prepareInbound(session, proposal)
	old.state = dynamicRecovering
	d.runner.states[old.plan.InterfaceName] = materializedState{desired: old.plan, remote: old.remote, dynamic: true, committed: true}
	cleanup := &recoveryCleanupBackend{runtimeBackend: backend, fail: true}
	d.runner.Reconciler = reconcile.New(cleanup)
	proposal.OperationID = [16]byte{3}
	if d.prepareInbound(session, proposal) != nil || backend.prepared != 1 {
		t.Fatal("replacement raced failed cleanup")
	}
	if resource := d.runner.links.resources[old.plan.OwnerAlias]; resource == nil || !resource.cleanup {
		t.Fatal("failed cleanup lost kernel ownership")
	}
	cleanup.fail = false
	d.runner.retryLinkCleanup(d.ctx)
	if d.prepareInbound(session, proposal) == nil || len(backend.removed) != 1 || backend.prepared != 2 {
		t.Fatal("replacement did not proceed after cleanup succeeded")
	}
}

func TestDynamicRecoveryReplacementAdmission(t *testing.T) {
	for _, scenario := range []string{"healthy", "attempting", "durable", "no-evidence", "policy-off", "bad-candidate", "bad-key", "bad-probe", "same-operation"} {
		t.Run(scenario, func(t *testing.T) {
			backend := &runtimeBackend{}
			d, session, proposal := dynamicFixture(t, backend)
			old := d.prepareInbound(session, proposal)
			old.state = dynamicRecovering
			state := materializedState{desired: old.plan, remote: old.remote, dynamic: true, committed: true}
			proposal.OperationID = [16]byte{3}
			switch scenario {
			case "healthy":
				old.state = dynamicUp
				state.active = true
			case "attempting":
				old.state = dynamicAttempting
			case "durable":
				d.runner.durable = &durableManager{records: map[uuid.UUID]durableRecord{old.remote: {}}}
			case "no-evidence":
				d.evidence = nil
			case "policy-off":
				d.runner.Desired.DynamicLinks.Mode = spec.DynamicLinksOff
			case "bad-candidate":
				proposal.Endpoint = netip.MustParseAddrPort("198.51.100.2:54000")
			case "bad-key":
				proposal.WGPublicKey = [32]byte(d.runner.Desired.PrivateKey.PublicKey())
			case "bad-probe":
				proposal.ProbeKey = [32]byte{}
			case "same-operation":
				proposal.OperationID = old.operationID
			}
			d.runner.states[old.plan.InterfaceName] = state
			if d.prepareInbound(session, proposal) != nil || d.attempts[old.remote] != old || len(backend.removed) != 0 || backend.prepared != 1 {
				t.Fatal("rejected Proposal changed retained resources")
			}
		})
	}
}

func TestDynamicOldDeadlineCannotCancelRecovery(t *testing.T) {
	d, session, proposal := dynamicFixture(t, &runtimeBackend{})
	attempt := d.prepareInbound(session, proposal)
	if attempt == nil {
		t.Fatal("inbound preparation failed")
	}
	ctx, cancel := context.WithCancel(d.ctx)
	defer cancel()
	attempt.cancel = cancel
	d.mu.Lock()
	d.armConnectivityDeadlineLocked(attempt, ctx)
	oldEpoch := attempt.deadlineEpoch
	d.commitAttemptLocked(attempt)
	attempt.state = dynamicRecovering
	d.armConnectivityDeadlineLocked(attempt, ctx)
	d.mu.Unlock()
	// Timer.Stop cannot retract a callback already waiting for the state lock.
	d.expireConnectivity(attempt, ctx, oldEpoch)
	if ctx.Err() != nil {
		t.Fatal("old establishment deadline cancelled a fresh recovery window")
	}
	d.expireConnectivity(attempt, ctx, attempt.deadlineEpoch)
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatal("current recovery deadline did not cancel connectivity")
	}
}

func TestDynamicInferenceFailureCleansReservation(t *testing.T) {
	for _, inbound := range []bool{false, true} {
		backend := &runtimeBackend{}
		d, session, proposal := dynamicFixture(t, backend)
		d.evidence = []inference.Evidence{{Link: "invalid"}}
		if inbound {
			if attempt := d.prepareInbound(session, proposal); attempt != nil {
				t.Fatal("accepted invalid inference")
			}
		} else if attempt, err := d.prepareOutbound(session); attempt != nil || err == nil {
			t.Fatal("proposed invalid inference")
		}
		if backend.prepared != 0 || len(backend.removed) != 0 || len(d.attempts) != 0 || backend.configured != 0 {
			t.Fatal("failed inference leaked or configured a reservation")
		}
	}
}

func TestDynamicCleanupSerializesInterfaceReuse(t *testing.T) {
	backend := &runtimeBackend{removeStarted: make(chan struct{}), removeRelease: make(chan struct{}), prepareCalled: make(chan struct{}, 2)}
	d, session, proposal := dynamicFixture(t, backend)
	old := d.prepareInbound(session, proposal)
	if old == nil {
		t.Fatal("inbound preparation failed")
	}
	<-backend.prepareCalled
	removed := make(chan struct{})
	go func() { d.failAttempt(old, "failure", dynamicProbing); close(removed) }()
	<-backend.removeStarted
	prepared := make(chan *dynamicAttempt, 1)
	go func() { next := d.prepareInbound(session, proposal); prepared <- next }()
	select {
	case <-backend.prepareCalled:
		close(backend.removeRelease)
		t.Fatal("new reservation raced old interface deletion")
	case <-time.After(50 * time.Millisecond):
	}
	close(backend.removeRelease)
	<-removed
	if next := <-prepared; next == nil || d.attempts[session.RemoteUID.UUID] != next {
		t.Fatal("new reservation did not resume after cleanup")
	}
	backend.removeStarted = nil
}

func TestEndpointEvidenceUsesActualListenPort(t *testing.T) {
	backend := &runtimeBackend{listenPort: 55000}
	d, _, _ := dynamicFixture(t, backend)
	observed := netip.MustParseAddrPort("192.0.2.1:63000")
	if err := d.runner.recordEndpointEvidence(d.ctx, "vl-seed", observed); err != nil {
		t.Fatal(err)
	}
	if got := d.evidence[0]; got.LocalListenPort != 55000 || got.ObservedEndpoint != observed {
		t.Fatalf("incorrect kernel mapping: %#v", got)
	}
	backend.listenPortErr = errors.New("device disappeared")
	if err := d.runner.recordEndpointEvidence(d.ctx, "vl-seed", netip.MustParseAddrPort("192.0.2.2:63000")); err == nil || d.evidence[0].ObservedEndpoint != observed {
		t.Fatal("failed kernel read replaced valid Evidence")
	}
}

func TestDynamicStopWaitsForWorkersBeforeCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		backend := &runtimeBackend{}
		d, session, proposal := dynamicFixture(t, backend)
		if attempt := d.prepareInbound(session, proposal); attempt == nil {
			t.Fatal("inbound preparation failed")
		}
		release := make(chan struct{})
		workerExited := make(chan struct{})
		order := make(chan bool, 1)
		backend.onRemove = func() {
			select {
			case <-workerExited:
				order <- true
			default:
				order <- false
			}
		}
		d.workers.Go(func() { <-d.ctx.Done(); <-release; close(workerExited) })
		stopped := make(chan struct{})
		go func() { d.stop(); close(stopped) }()
		synctest.Wait()
		<-d.ctx.Done()
		select {
		case <-stopped:
			close(release)
			t.Fatal("stop returned before its worker exited")
		default:
		}
		close(release)
		<-stopped
		if len(backend.removed) != 1 || !<-order {
			t.Fatal("interface cleanup preceded worker exit or was omitted")
		}
		if attempt := d.prepareInbound(session, proposal); attempt != nil || backend.prepared != 1 {
			t.Fatal("stopped runtime prepared another Link")
		}
	})
}

func TestDynamicResponsesCannotAffectAnotherAttempt(t *testing.T) {
	for _, kind := range []message.Type{message.DynamicLinkAccept, message.DynamicLinkDecline} {
		for _, scenario := range []string{"wrong-session", "wrong-operation", "late-response"} {
			t.Run(fmt.Sprintf("%d/%s", kind, scenario), func(t *testing.T) {
				backend := &runtimeBackend{}
				d, session, proposal := dynamicFixture(t, backend)
				attempt, err := d.prepareOutbound(session)
				if err != nil || attempt == nil {
					t.Fatal("preparation failed")
				}
				response := proposal
				response.Type = kind
				response.OperationID = attempt.operationID
				responding := session
				switch scenario {
				case "wrong-session":
					copy := *session
					responding = &copy
				case "wrong-operation":
					response.OperationID[0] ^= 1
				case "late-response":
					d.failAttempt(attempt, "timeout", dynamicProposing)
				}
				removed := len(backend.removed)
				if err := d.handleRoutedMessage(responding, response); err != nil {
					t.Fatal(err)
				}
				if backend.configured != 0 || len(backend.removed) != removed || len(d.pendingCleanups) != 0 {
					t.Fatal("unmatched response changed resources")
				}
				if scenario != "late-response" && d.attempts[attempt.remote] != attempt {
					t.Fatal("unmatched response replaced active Attempt")
				}
			})
		}
	}
}

func TestDynamicConfigurationFailureCleansReservation(t *testing.T) {
	backend := &runtimeBackend{configureErr: errors.New("kernel rejected configuration")}
	d, session, proposal := dynamicFixture(t, backend)
	attempt := d.prepareInbound(session, proposal)
	if attempt == nil {
		t.Fatal("preparation failed")
	}
	if backend.configured != 0 {
		t.Fatal("WG configured before probing")
	}
	result := linkdiscovery.PeerResult{Local: attempt.udp.primary.Endpoint(), Endpoint: proposal.Endpoint}
	err := d.handoff(attempt, result)
	if err == nil {
		t.Fatal("handoff should fail")
	}
	d.failAttempt(attempt, err.Error(), dynamicProbing)
	if backend.configured != 1 || len(backend.removed) != 1 || len(d.attempts) != 0 {
		t.Fatal("handoff failure leaked resources")
	}
}

func TestDynamicCandidateRemainsFrozenAfterEvidenceUpdate(t *testing.T) {
	d, session, _ := dynamicFixture(t, &runtimeBackend{})
	attempt, err := d.prepareOutbound(session)
	if err != nil || attempt == nil {
		t.Fatal("outbound preparation failed")
	}
	if err := d.setEvidence("vl-seed", 51000, netip.MustParseAddrPort("192.0.2.9:63000")); err != nil {
		t.Fatal(err)
	}
	proposal := dynamicLinkMessage(message.DynamicLinkPropose, attempt)
	if proposal.Endpoint != netip.MustParseAddrPort("192.0.2.1:53000") {
		t.Fatalf("store update changed the frozen Candidate: %v", proposal.Endpoint)
	}
}

// Exercise the real routed VFP callbacks and response timer. Only the kernel
// backend and the remote peer's decision are faked; no connectivity sockets are
// needed for these failures before an accepted Attempt starts connectivity.
func TestDynamicRoutedFailureRetainsPathAndAllowsBudgetedRetry(t *testing.T) {
	for _, scenario := range []string{"timeout", "decline", "closed", "rejected-candidate"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				backend := &runtimeBackend{}
				d, remote, response := dynamicFixture(t, backend)
				d.runner.Desired.LoopbackV6 = netip.MustParseAddr("fd00::1")
				d.runner.Desired.LoopbackPoolV6 = netip.MustParsePrefix("fd00::/64")
				seed := reconcile.LinkPlan{InterfaceName: "vl-seed", OwnerAlias: "seed"}
				d.runner.states[seed.InterfaceName] = materializedState{desired: seed}
				backend.reachable = []netip.Addr{remote.RemoteLoopbackV6}
				var proposed message.Message
				peer := engine.New(engine.Config{
					Context: engine.RoutedSession, LocalUID: remote.RemoteUID,
					LocalLoopbackV6: remote.RemoteLoopbackV6, LoopbackPoolV6: d.runner.Desired.LoopbackPoolV6,
					OperationalMessage: func(session *engine.Session, value message.Message) error {
						proposed = value
						switch scenario {
						case "decline":
							return session.Send(message.Message{Type: message.DynamicLinkDecline, OperationID: value.OperationID})
						case "closed":
							return session.Close()
						case "rejected-candidate":
							response.Type, response.OperationID = message.DynamicLinkAccept, value.OperationID
							response.Endpoint = netip.MustParseAddrPort("198.51.100.1:54000")
							return session.Send(response)
						}
						return nil
					},
				})
				localConn, remoteConn := net.Pipe()
				d.workers.Go(func() { d.serveRouted(d.ctx, localConn, remote.RemoteLoopbackV6) })
				d.workers.Go(func() { _ = peer.Run(d.ctx, remoteConn) })
				synctest.Wait()
				if proposed.Type != message.DynamicLinkPropose || proposed.Endpoint != netip.MustParseAddrPort("192.0.2.1:53000") {
					t.Fatalf("baseline Proposal did not reach routed peer: %#v", proposed)
				}
				// Also expire Decline's reservation reuse window.
				time.Sleep(2 * dynamicResponseTimeout)
				synctest.Wait()
				if len(d.attempts) != 0 || len(d.pendingCleanups) != 0 || len(backend.removed) != 1 || backend.configured != 0 {
					t.Fatal("routed failure did not clean its tentative Attempt")
				}
				if len(d.runner.states) != 1 || d.runner.states[seed.InterfaceName].desired.OwnerAlias != seed.OwnerAlias || len(d.evidence) != 1 || d.evidence[0].Link != seed.InterfaceName {
					t.Fatal("fallback removed the provisioned Link or its Evidence")
				}
				if err := d.setEvidence(seed.InterfaceName, 51000, netip.MustParseAddrPort("192.0.2.9:63000")); err != nil {
					t.Fatal(err)
				}
				state := d.targets[remote.RemoteLoopbackV6]
				state.nextAttempt = time.Now().Add(time.Minute)
				if d.reserveDial(remote.RemoteLoopbackV6) {
					t.Fatal("Evidence bypassed backoff")
				}
				time.Sleep(time.Minute)
				if !d.reserveDial(remote.RemoteLoopbackV6) {
					t.Fatal("failed target never became eligible again")
				}
				<-d.outboundSessions
				d.finishRoutedDial(remote.RemoteLoopbackV6, false)

			})
		})
	}
}

type fakeProbeSocket struct{ local netip.AddrPort }

func (s *fakeProbeSocket) Endpoint() netip.AddrPort          { return s.local }
func (s *fakeProbeSocket) Send([]byte, netip.AddrPort) error { return nil }
func (s *fakeProbeSocket) Close() error                      { return nil }

func TestDynamicWinningProposalReleasesSupersededRoutedSession(t *testing.T) {
	for _, reuseSession := range []bool{false, true} {
		t.Run(fmt.Sprintf("reuse-session-%v", reuseSession), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				backend := &runtimeBackend{}
				d, remote, proposal := dynamicFixture(t, backend)
				d.runner.Desired.LoopbackV6 = netip.MustParseAddr("fd00::1")
				d.runner.Desired.LoopbackPoolV6 = netip.MustParsePrefix("fd00::/64")
				peerConfig := engine.Config{Context: engine.RoutedSession, LocalUID: remote.RemoteUID,
					LocalLoopbackV6: remote.RemoteLoopbackV6, LoopbackPoolV6: d.runner.Desired.LoopbackPoolV6}
				if !d.reserveDial(remote.RemoteLoopbackV6) {
					t.Fatal("could not reserve the original outbound slot")
				}
				originalDone := make(chan struct{})
				localConn, peerConn := net.Pipe()
				d.workers.Go(func() {
					defer close(originalDone)
					defer func() { <-d.outboundSessions }()
					d.serveRouted(d.ctx, localConn, remote.RemoteLoopbackV6)
				})
				d.workers.Go(func() { _ = engine.New(peerConfig).Run(d.ctx, peerConn) })
				synctest.Wait()
				old := d.attempts[remote.RemoteUID.UUID]
				if old == nil || old.state != dynamicProposing {
					t.Fatal("original routed proposal did not become operational")
				}
				winningSession := old.session
				if !reuseSession {
					localConfig := engine.Config{Context: engine.RoutedSession,
						LocalUID:        message.UID{UUID: d.runner.Desired.UUID},
						LocalLoopbackV6: d.runner.Desired.LoopbackV6, LoopbackPoolV6: d.runner.Desired.LoopbackPoolV6,
						Operational: func(session *engine.Session) error { winningSession = session; return nil }}
					incoming, peerIncoming := net.Pipe()
					d.workers.Go(func() { _ = engine.New(localConfig).Run(d.ctx, incoming) })
					d.workers.Go(func() { _ = engine.New(peerConfig).Run(d.ctx, peerIncoming) })
					synctest.Wait()
					if winningSession == old.session {
						t.Fatal("winning routed session did not become operational")
					}
				}
				next := d.prepareInbound(winningSession, proposal)
				synctest.Wait()
				if next == nil || next == old || d.attempts[old.remote] != next || next.state != dynamicProbing ||
					backend.prepared != 1 || len(backend.removed) != 0 || next.plan.ListenPort != old.plan.ListenPort {
					t.Fatal("winning proposal did not retain its reservation and current attempt")
				}
				if winningSession.Context.Err() != nil {
					t.Fatal("arbitration closed the winning session")
				}
				select {
				case <-originalDone:
					if reuseSession {
						t.Fatal("still-used routed session was closed")
					}
					if len(d.outboundSessions) != 0 || d.targets[remote.RemoteLoopbackV6].dialing {
						t.Fatal("superseded connection retained its dial slot")
					}
				default:
					if !reuseSession {
						t.Fatal("superseded routed TCP session remained open")
					}
				}
			})
		})
	}
}

func TestCommittedDeadlineUsesLastConfirmationAcrossRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, session, proposal := dynamicFixture(t, &runtimeBackend{})
		a := d.prepareInbound(session, proposal)
		ctx, cancel := context.WithCancel(d.ctx)
		defer cancel()
		a.cancel, a.state = cancel, dynamicRecovering
		d.runner.Desired.DynamicLinks.RecoveryTimeout = time.Minute
		d.runner.states[a.plan.InterfaceName] = materializedState{desired: a.plan, committed: true, lastPong: time.Now(), dynamic: true}
		d.armConnectivityDeadlineLocked(a, ctx)
		time.Sleep(40 * time.Second)
		// A new supervisor or adoption uses the same persisted confirmation.
		d.armConnectivityDeadlineLocked(a, ctx)
		time.Sleep(19 * time.Second)
		if ctx.Err() != nil {
			t.Fatal("deadline expired early")
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if ctx.Err() == nil {
			t.Fatal("retry extended long recovery deadline")
		}
	})
}
