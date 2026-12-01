package runtime

import (
	"context"
	"maps"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/velvet-fabric/velvet-fabric/internal/babel"
	"github.com/velvet-fabric/velvet-fabric/internal/reconcile"
)

type Event struct {
	Event         string `json:"event"`
	Status        string `json:"status,omitempty"`
	NodeUID       string `json:"node_uid,omitempty"`
	Peer          string `json:"peer,omitempty"`
	Interface     string `json:"interface,omitempty"`
	RemoteUID     string `json:"remote_uid,omitempty"`
	RemoteIP      string `json:"remote_ip,omitempty"`
	LocalEndpoint string `json:"local_endpoint,omitempty"`
	Error         string `json:"error,omitempty"`
}

type Runner struct {
	progress       atomic.Pointer[time.Time]
	links          linkManager
	ports          portPool
	durable        *durableManager
	warm           *warmLinks
	Desired        *reconcile.DesiredState
	Reconciler     *reconcile.Reconciler
	Interval       time.Duration
	Log            func(Event)
	Ready          chan<- error
	RuntimeDir     string // default /run/velvet; survives daemon restarts within one boot
	PolicyStateDir string // default /var/lib/velvet; persistent across runtime reloads
	policySeed     map[netip.Addr]*dynamicTarget

	mu      sync.RWMutex
	states  map[string]materializedState
	babel   *babel.Manager
	dynamic *dynamicLinkEngine
}

type Status struct {
	Links            []LinkStatus    `json:"links,omitempty"`
	DurableLinks     int             `json:"durable_links"`
	Durable          []DurableStatus `json:"durable,omitempty"`
	NodeUID          string          `json:"node_uid"`
	ConfiguredLinks  int             `json:"configured_links"`
	EstablishedLinks int             `json:"established_links"`
	DynamicLinks     int             `json:"dynamic_links"`
	Babel            *babel.Status   `json:"babel,omitempty"`
}

type materializedState struct {
	desired   reconcile.LinkPlan
	local     []netip.Prefix
	peers     []netip.Addr
	remote    uuid.UUID
	dynamic   bool
	active    bool
	committed bool
	lastPong  time.Time
}

func (r *Runner) Run(ctx context.Context, once bool) error {
	// Runtime port pinning must not change the effective configuration used by reload.
	compiled := *r.Desired
	compiled.Links = append([]reconcile.LinkPlan(nil), r.Desired.Links...)
	r.Desired = &compiled
	r.ports.vfpPort = r.Desired.VFPPort
	if r.Desired.Babel == nil {
		root := r.PolicyStateDir
		if root == "" {
			root = "/var/lib/velvet"
		}
		if err := babel.StopInstance(ctx, filepath.Join(root, r.Desired.UUID.String())); err != nil {
			r.signalReady(err)
			return err
		}
	}
	retained := r.prepareWarmLinks(ctx)
	initial := compiled
	initial.RetainedLinks = retained
	if err := r.Reconciler.PrepareRuntime(ctx, &initial); err != nil {
		r.signalReady(err)
		return err
	}
	if err := r.reserveStaticPorts(ctx); err != nil {
		r.signalReady(err)
		return err
	}
	if err := r.Reconciler.Reconcile(ctx, &initial); err != nil {
		r.signalReady(err)
		return err
	}
	r.log(Event{Event: "velvet-reconcile", Status: "success", NodeUID: r.Desired.UUID.String()})

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	r.mu.Lock()
	r.states = make(map[string]materializedState)
	r.mu.Unlock()
	if r.Desired.Babel != nil {
		r.babel = babel.New(r.Desired.Babel, func(event babel.Event) {
			r.log(Event{Event: "babel-rs", Status: event.Status, NodeUID: r.Desired.UUID.String(), Error: event.Error})
		})
	}

	r.dynamic = newDynamicLinkEngine(r)
	if err := r.openDurable(); err != nil {
		r.signalReady(err)
		return err
	}
	if err := r.dynamic.start(ctx); err != nil {
		r.signalReady(err)
		return err
	}
	babelDone := r.startBabel(ctx)
	defer func() { cancel(); waitForBabel(babelDone) }()
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
		r.dynamic.stop()
	}()
	workers.Go(func() { r.durable.run(ctx) })
	r.markProgress(time.Now())
	r.signalReady(nil)

	established := make(chan struct{}, len(r.Desired.Links))
	for _, plan := range r.Desired.Links {
		workers.Go(func() { r.runLink(ctx, plan, established) })
	}
	if once {
		return waitForLinks(ctx, established, len(r.Desired.Links))
	}
	if r.Interval > 0 {
		workers.Go(func() { r.maintain(ctx) })
	}
	select {
	case <-ctx.Done():
		return nil
	case err := <-r.dynamic.errors:
		return err
	}
}

func (r *Runner) startBabel(ctx context.Context) chan struct{} {
	if r.Desired.Babel == nil {
		return nil
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.babel.Run(ctx)
	}()
	return done
}

func waitForBabel(done <-chan struct{}) {
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(6 * time.Second):
	}
}

func waitForLinks(ctx context.Context, established <-chan struct{}, count int) error {
	for range count {
		select {
		case <-established:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (r *Runner) signalReady(err error) {
	if r.Ready == nil {
		return
	}
	select {
	case r.Ready <- err:
	default:
	}
}

func (r *Runner) Status() Status {
	r.mu.RLock()
	var established, dynamic int
	automaticPeers := map[string]bool{}
	for _, state := range r.states {
		if !state.active {
			continue
		}
		if state.dynamic {
			dynamic++
			automaticPeers[state.remote.String()] = true
		} else {
			established++
		}
	}
	r.mu.RUnlock()
	status := Status{
		NodeUID: r.Desired.UUID.String(), ConfiguredLinks: len(r.Desired.Links),
		EstablishedLinks: established, DynamicLinks: dynamic,
	}
	if r.durable != nil {
		status.Durable = r.durable.status()
		for _, record := range status.Durable {
			if record.Confirmed {
				status.DurableLinks++
				if automaticPeers[record.Peer.UUID] {
					status.DynamicLinks--
				}
			}
		}
	}
	status.Links = r.linkStatus(status.Durable)
	if r.babel != nil {
		value := r.babel.Status()
		status.Babel = &value
	}
	return status
}

func (r *Runner) maintain(ctx context.Context) {
	ticker := time.NewTicker(r.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.links.resourceMu.Lock()
			err := r.Reconciler.Maintain(ctx, r.liveDesired())
			r.links.resourceMu.Unlock()
			if err != nil {
				r.log(Event{Event: "velvet-reconcile", Status: "failed", NodeUID: r.Desired.UUID.String(), Error: err.Error()})
				continue
			}
			if r.maintainMaterialized(ctx) {
				r.markProgress(time.Now())
			}
		}
	}
}

func (r *Runner) maintainMaterialized(ctx context.Context) bool {
	healthy := true
	// A snapshot must not outlive Dynamic-Link deletion and interface reuse.
	r.dynamic.resourceMu.Lock()
	defer r.dynamic.resourceMu.Unlock()
	for _, state := range r.materializedStates() {
		if err := r.materializeLink(ctx, state.desired, state.local, state.peers); err != nil {
			healthy = false
			r.log(Event{Event: "velvet-reconcile", Status: "failed", Peer: state.desired.PeerName, Interface: state.desired.InterfaceName, Error: err.Error()})
		}
	}
	return healthy
}

func (r *Runner) materializedStates() []materializedState {
	r.mu.RLock()
	defer r.mu.RUnlock()
	result := make([]materializedState, 0, len(r.states))
	for _, state := range r.states {
		result = append(result, state)
	}
	return result
}

func (r *Runner) log(event Event) {
	if r.Log != nil {
		r.Log(event)
	}
}

// InheritDynamic preserves peer identity, remote policy and independent budgets
// across an effective configuration reload. The previous runtime must be stopped.
func (r *Runner) InheritDynamic(previous *Runner) {
	if previous == nil || previous.dynamic == nil {
		return
	}
	d := previous.dynamic
	d.mu.Lock()
	defer d.mu.Unlock()
	r.policySeed = make(map[netip.Addr]*dynamicTarget)
	if r.Desired.UUID != previous.Desired.UUID || r.Desired.LoopbackV6 != previous.Desired.LoopbackV6 || r.Desired.LoopbackPoolV6 != previous.Desired.LoopbackPoolV6 {
		return
	}
	for addr, target := range d.targets {
		copy := *target
		copy.failedIPs = maps.Clone(target.failedIPs)
		copy.dialing = false
		copy.pendingQuery = false
		r.policySeed[addr] = &copy
	}
}

// Progress is advanced by completed maintenance, not by the notification ticker.
func (r *Runner) markProgress(now time.Time) {
	// Keep the monotonic reading: wall-clock corrections must not change the
	// watchdog's elapsed time since successful maintenance.
	r.progress.Store(&now)
}

func (r *Runner) Progressing(now time.Time) bool {
	last := r.progress.Load()
	return last != nil && now.Sub(*last) < max(3*r.Interval, 15*time.Second)
}
