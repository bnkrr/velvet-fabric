package runtime

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/google/uuid"
	"github.com/velvet-fabric/velvet-fabric/internal/reconcile"
	"github.com/velvet-fabric/velvet-fabric/internal/vfp/engine"
	"github.com/velvet-fabric/velvet-fabric/internal/vfp/message"
)

func (d *dynamicLinkEngine) startOutbound(session *engine.Session) error {
	attempt, err := d.prepareOutbound(session)
	if err != nil {
		return err
	}
	if attempt == nil {
		return session.Close()
	}
	if err := session.Send(dynamicLinkMessage(message.DynamicLinkPropose, attempt)); err != nil {
		d.failAttempt(attempt, "send Proposal failed", dynamicProposing)
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.isCurrentAttemptLocked(attempt) || attempt.state != dynamicProposing {
		return nil
	}
	attempt.responseTimer = time.AfterFunc(dynamicResponseTimeout, func() {
		d.failAttempt(attempt, "response timeout", dynamicProposing)
	})
	d.runner.log(Event{Event: "velvet-dynamic-attempt", Status: "proposed", RemoteUID: attempt.remote.String(), Interface: attempt.plan.InterfaceName})
	return nil
}

func (d *dynamicLinkEngine) prepareOutbound(session *engine.Session) (*dynamicAttempt, error) {
	d.resourceMu.Lock()
	defer d.resourceMu.Unlock()
	var cleanup *reconcile.LinkPlan
	var failure error
	d.mu.Lock()
	defer func() {
		d.mu.Unlock()
		if cleanup != nil {
			d.removeInterface(*cleanup, failure.Error())
		}
	}()
	if d.stopped || d.ctx.Err() != nil {
		return nil, context.Canceled
	}
	remoteID := session.RemoteUID.UUID
	remoteLoopback := session.RemoteLoopbackV6
	// A policy update may arrive during TCP establishment. Recheck admission
	// before allocating a fresh Attempt; receipt cannot reset its retry budget.
	target := d.targetLocked(remoteLoopback, time.Now())
	if target == nil || (target.uid != uuid.Nil && target.uid != remoteID) {
		return nil, nil
	}
	target.uid, target.bound = remoteID, true
	if !d.active() || (target.policy != nil && !target.policy.Accept) {
		return nil, nil
	}
	if d.runner.durable.has(remoteID) || d.runner.hasDirectLink(remoteID) || d.attempts[remoteID] != nil || d.pendingCleanups[remoteID] != nil {
		return nil, nil
	}
	if d.resourceCountLocked() >= maxDynamicLinks {
		d.runner.log(Event{Event: "velvet-dynamic-attempt", Status: "failed", RemoteUID: remoteID.String(), Error: "dynamic Link limit reached"})
		return nil, nil
	}
	if len(d.evidence) == 0 {
		d.runner.log(Event{Event: "velvet-dynamic-attempt", Status: "failed", RemoteUID: remoteID.String(), Error: "no Endpoint Observation"})
		return nil, nil
	}
	operationID, err := newOperationID()
	if err != nil {
		return nil, err
	}
	hint, ok := d.outboundHintLocked(target)
	if !ok {
		return nil, errors.New("cannot infer Candidate from Endpoint Evidence")
	}
	attempt, err := d.prepareAttemptLocked(session, operationID, true, reconcile.LinkPlan{}, hint)
	if err != nil {
		failure = err
		cleanup = d.fallbackLocked(attempt, err.Error())
		return nil, err
	}
	attempt.state = dynamicProposing
	return attempt, nil
}

func (d *dynamicLinkEngine) handleRoutedMessage(session *engine.Session, value message.Message) error {
	switch value.Type {
	case message.DurableCheck:
		if d.runner.durable != nil {
			return d.runner.durable.handleCheck(session, value)
		}
		return nil
	case message.DiscoveryControl:
		return d.handleDiscoveryControl(session, value)
	case message.DynamicLinkPropose:
		return d.handleProposal(session, value)
	case message.DynamicLinkAccept:
		return d.handleAccept(session, value)
	case message.DynamicLinkDecline:
		d.handleDecline(session, value)
	}
	return nil
}

func (d *dynamicLinkEngine) handleProposal(session *engine.Session, value message.Message) error {
	attempt := d.prepareInbound(session, value)
	if attempt == nil {
		decline := message.Message{Type: message.DynamicLinkDecline, OperationID: value.OperationID}
		if !d.allowsInbound() {
			decline.DeclineReason = message.DeclinePolicy
			decline.Policy = &message.DynamicLinkPolicy{Revision: d.policyRevision, Accept: false}
		}
		return session.Send(decline)
	}
	if err := session.Send(dynamicLinkMessage(message.DynamicLinkAccept, attempt)); err != nil {
		d.failAttempt(attempt, "send Accept failed", dynamicProbing)
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.isCurrentAttemptLocked(attempt) {
		d.startProbeLocked(attempt)
		d.runner.log(Event{Event: "velvet-dynamic-attempt", Status: "accepted", RemoteUID: attempt.remote.String(), Interface: attempt.plan.InterfaceName})
	}
	return nil
}

func (d *dynamicLinkEngine) prepareInbound(session *engine.Session, value message.Message) *dynamicAttempt {
	d.resourceMu.Lock()
	defer d.resourceMu.Unlock()
	var cleanup *reconcile.LinkPlan
	var failure error
	d.mu.Lock()
	defer func() {
		d.mu.Unlock()
		if cleanup != nil {
			d.removeInterface(*cleanup, failure.Error())
		}
	}()
	remoteID := session.RemoteUID.UUID
	if d.stopped || d.ctx.Err() != nil || !d.allowsInbound() || d.runner.durable.has(remoteID) || !d.candidateAllowed(value.Endpoint) || d.runner.hasDirectLink(remoteID) {
		return nil
	}
	current := d.attempts[remoteID]
	_, pending := d.pendingCleanups[remoteID]
	if current == nil && !pending && d.resourceCountLocked() >= maxDynamicLinks {
		return nil
	}
	if value.Endpoint.Port() == 0 || !candidateIP(value.Endpoint.Addr()) || value.ProbeKey == [32]byte{} || value.WGPublicKey == [32]byte(d.runner.Desired.PrivateKey.PublicKey()) {
		return nil
	}
	if current != nil && current.state != dynamicRecovering && (current.state != dynamicProposing || !current.localProposal || bytes.Compare(d.runner.Desired.UUID[:], remoteID[:]) < 0) {
		return nil
	}
	var retiringLink string
	if current != nil && current.state == dynamicRecovering {
		if value.OperationID == current.operationID {
			return nil
		}
		retiringLink = current.plan.InterfaceName
	}
	hint, ok := d.inboundHintLocked(value.Endpoint, retiringLink)
	if !ok {
		return nil
	}

	// A cold peer may have lost its WG receiver while we retain the old Link.
	// Only its fresh, valid routed Proposal can replace a recovering ordinary
	// Link. Control loss alone still preserves the committed data plane.
	if current != nil && current.state == dynamicRecovering {
		d.discardAttemptLocked(remoteID, current)
		d.mu.Unlock()
		d.removeInterface(current.plan, "fresh Proposal replaces recovering Link")
		d.mu.Lock()
		// Keep resourceMu throughout retirement so old cleanup cannot race a
		// new generation. Failed kernel cleanup must finish before reuse.
		d.runner.links.mu.Lock()
		_, retained := d.runner.links.resources[current.plan.OwnerAlias]
		d.runner.links.mu.Unlock()
		if retained || d.stopped || d.ctx.Err() != nil || d.runner.durable.has(remoteID) || d.runner.hasDirectLink(remoteID) {
			return nil
		}
		current = nil
	}
	var plan reconcile.LinkPlan
	if current != nil {
		// In simultaneous proposals the smaller UUID wins. The other side keeps
		// its reserved interface so the winning operation can reuse its ifindex.
		plan = current.plan
		d.discardAttemptLocked(remoteID, current)
		// The losing outbound session no longer owns an Attempt. Closing it
		// releases its dial slot; a late close callback cannot affect the
		// replacement. A proposal reusing this same session keeps it alive.
		if current.session != nil && current.session != session {
			_ = current.session.Close()
		}
	}
	if cleanup := d.pendingCleanups[remoteID]; cleanup != nil && plan.InterfaceName == "" {
		plan = cleanup.plan
	}
	d.cancelDeferredCleanupLocked(remoteID)
	attempt, err := d.prepareAttemptLocked(session, value.OperationID, false, plan, hint)
	if err == nil {
		err = d.configureAttemptLocked(attempt, value)
	}
	if err != nil {
		failure = err
		cleanup = d.fallbackLocked(attempt, err.Error())
		return nil
	}
	return attempt
}

func (d *dynamicLinkEngine) handleAccept(session *engine.Session, value message.Message) error {
	d.resourceMu.Lock()
	defer d.resourceMu.Unlock()
	var cleanup *reconcile.LinkPlan
	var cleanupReason string
	d.mu.Lock()
	defer func() {
		d.mu.Unlock()
		if cleanup != nil {
			d.removeInterface(*cleanup, cleanupReason)
		}
	}()
	attempt := d.proposingAttemptLocked(session, value.OperationID)
	if attempt == nil {
		d.runner.log(Event{Event: "velvet-frame", Status: "discarded", Error: "DYNAMIC_LINK_ACCEPT references an unknown operation"})
		return nil
	}
	if err := d.configureAttemptLocked(attempt, value); err != nil {
		cleanupReason = err.Error()
		cleanup = d.fallbackLocked(attempt, cleanupReason)
		return nil
	}
	d.startProbeLocked(attempt)
	return nil
}

func (d *dynamicLinkEngine) handleDecline(session *engine.Session, value message.Message) {
	d.mu.Lock()
	defer d.mu.Unlock()
	attempt := d.proposingAttemptLocked(session, value.OperationID)
	if attempt == nil {
		d.runner.log(Event{Event: "velvet-frame", Status: "discarded", Error: "DYNAMIC_LINK_DECLINE references an unknown operation"})
		return
	}
	if target := d.targets[session.RemoteLoopbackV6]; target != nil {
		d.mergePolicyLocked(target, value.Policy)
	}
	// The peer's winning simultaneous Proposal can cross this DECLINE. Delay
	// deletion so it can reuse the ifindex and avoid a stale IPv6 zone cache.
	// Count an ordinary decline only if no winning Proposal reused the plan.
	if plan := d.finishFailedAttemptLocked(attempt, "Proposal declined", false); plan != nil {
		var failedIP netip.Addr
		if value.DeclineReason == message.DeclineOrdinary {
			failedIP = attempt.candidate.Addr()
		}
		d.deferCleanupLocked(attempt.remote, *plan, "Proposal declined", failedIP)
	}
}

func (d *dynamicLinkEngine) proposingAttemptLocked(session *engine.Session, operationID [16]byte) *dynamicAttempt {
	attempt := d.attempts[session.RemoteUID.UUID]
	if attempt == nil || attempt.session != session || attempt.operationID != operationID || attempt.state != dynamicProposing {
		return nil
	}
	return attempt
}

func (d *dynamicLinkEngine) isCurrentAttemptLocked(attempt *dynamicAttempt) bool {
	return d.attempts[attempt.remote] == attempt
}

func dynamicLinkMessage(kind message.Type, attempt *dynamicAttempt) message.Message {
	return message.Message{
		Type: kind, OperationID: attempt.operationID,
		WGPublicKey: [32]byte(attempt.plan.PrivateKey.PublicKey()),
		Endpoint:    attempt.candidate,
		ProbeKey:    attempt.udp.receiver.Key,
	}
}
