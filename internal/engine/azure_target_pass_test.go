package engine

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"math"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rajasdevel/netshift/internal/config"
	"github.com/rajasdevel/netshift/internal/store"
)

// serial runs a test's runner wrapper one call at a time, so the wrapper can
// keep plain counters and edit the fake while a pass runs targets at once.
func serial(fn runnerFunc) runnerFunc {
	var mu sync.Mutex
	return func(ctx context.Context, program string, args, env []string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		return fn(ctx, program, args, env)
	}
}

// passFixture is allowlistFixture with two more rules on NSG one, listed right
// after its first, so the profile order is one, one-b, one-c, two, database,
// cluster, files, secrets. one-b spells the NSG and its resource group in
// other cases, as Azure allows. sam@laptop is enrolled at 8.8.4.4.
func passFixture(t *testing.T) (*Engine, *deviceCloud) {
	t.Helper()
	e, f := allowlistFixture(t)
	a := e.Config.Actions["allow"]
	n := f.nsgs[strings.ToLower(config.NSGResourceID(a.Targets[0]))]
	var extra []config.Target
	for i, id := range []string{"one-b", "one-c"} {
		target := a.Targets[0]
		target.ID, target.Rule = id, "managed-"+id
		r := n.Rules[0]
		r.Name, r.ID, r.Priority = target.Rule, expectedResourceID(target), r.Priority+1+i
		r.Sources = slices.Clone(r.Sources)
		n.Rules = append(n.Rules, r)
		if id == "one-b" {
			target.NSG, target.ResourceGroup = strings.ToUpper(target.NSG), "Test-Group"
		}
		target.Template, target.RuleShape = captureTemplate(r), ruleShape(r)
		extra = append(extra, target)
	}
	a.Targets = slices.Concat(a.Targets[:1], extra, a.Targets[1:])
	e.Config.Actions["allow"] = a
	if err := e.Config.Validate(); err != nil {
		t.Fatal(err)
	}
	e = deviceEngine(t, e.Config, f, e.Config.Identity)
	driveDevice(t, e, "8.8.4.4")
	return e, f
}

// targetByID returns a's target with this ID.
func targetByID(a config.ActionConfig, id string) config.Target {
	return a.Targets[slices.IndexFunc(a.Targets, func(t config.Target) bool { return t.ID == id })]
}

// callResource names the Azure resource an Azure CLI call reads or changes:
// an NSG, a PostgreSQL server, a DocumentDB cluster, or a list's account or vault.
func callResource(args []string) string {
	switch args[0] {
	case "network":
		name := argValue(args, "--nsg-name")
		if name == "" {
			name = argValue(args, "--name")
		}
		return "nsg:" + strings.ToLower(name)
	case "tag":
		id := argValue(args, "--resource-id")
		return "nsg:" + strings.ToLower(id[strings.LastIndex(id, "/")+1:])
	case "postgres":
		return "pg:" + strings.ToLower(argValue(args, "--server-name"))
	case "rest":
		cluster, _, _ := strings.Cut(argValue(args, "--url"), "/firewallRules")
		return "docdb:" + strings.ToLower(cluster[strings.LastIndex(cluster, "/")+1:])
	case "storage":
		return "storage:" + strings.ToLower(cmp.Or(argValue(args, "--account-name"), argValue(args, "--name")))
	}
	return args[0] + ":" + strings.ToLower(argValue(args, "--name"))
}

// sleepEachCall makes every Azure CLI call take a second of fake time.
func sleepEachCall(context.Context, []string) error {
	time.Sleep(time.Second)
	return nil
}

// A pass reconciles independent targets at once but never two targets of one
// resource. Every call sleeps in fake time, so items that overlap have calls
// that overlap; a sequential pass never has two calls in flight.
func TestPassRunsTargetsConcurrentlyOnePerResource(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, f := passFixture(t)
		var mu sync.Mutex
		perResource, inFlight, peak := map[string]int{}, 0, 0
		f.gate = func(ctx context.Context, args []string) error {
			r := callResource(args)
			mu.Lock()
			perResource[r]++
			inFlight++
			peak = max(peak, inFlight)
			if perResource[r] > 1 {
				t.Errorf("two calls on %s at once: %v", r, args)
			}
			mu.Unlock()
			time.Sleep(time.Second)
			mu.Lock()
			perResource[r]--
			inFlight--
			mu.Unlock()
			return nil
		}
		driveDevice(t, e, "208.67.222.222")
		if peak < 2 || peak > maxTargetsInFlight {
			t.Fatalf("at most %d calls were in flight; want 2 to %d", peak, maxTargetsInFlight)
		}
		assertDeviceIPs(t, e, f, "9.9.9.9", "208.67.222.222")
		assertList(t, f, "storage:filesaccount", "9.9.9.9", "4.2.2.0/24", "208.67.222.222")
	})
}

// heldCalls holds every Azure CLI call until the test releases it.
type heldCalls struct {
	mu    sync.Mutex
	calls []*heldCall
}

type heldCall struct {
	resource, name string
	release        chan struct{}
}

func (h *heldCalls) gate(ctx context.Context, args []string) error {
	c := &heldCall{callResource(args), argValue(args, "--name"), make(chan struct{})}
	h.mu.Lock()
	h.calls = append(h.calls, c)
	h.mu.Unlock()
	select {
	case <-c.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// held waits until the engine is blocked and returns the calls it waits on.
func (h *heldCalls) held() []*heldCall {
	synctest.Wait()
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.calls)
}

func (h *heldCalls) release(c *heldCall) {
	h.mu.Lock()
	h.calls = slices.DeleteFunc(h.calls, func(x *heldCall) bool { return x == c })
	h.mu.Unlock()
	close(c.release)
}

func heldResources(calls []*heldCall) []string {
	var out []string
	for _, c := range calls {
		out = append(out, c.resource)
	}
	return slices.Sorted(slices.Values(out))
}

// A free slot goes to the earliest-listed target whose resource is free: the
// database starts while NSG one's other rules wait, and when NSG one's first
// rule finishes, its next rule starts before the later storage account.
func TestPassAdmitsTargetsInProfileOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, f := passFixture(t)
		var h heldCalls
		f.gate = h.gate
		e.State.IP = "208.67.222.222"
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- e.runDevices(ctx, "allow", e.Config.Actions["allow"], e.State.IP, false) }()
		// stop ends the pass before failing, so a wrong order is reported as
		// such rather than as a bubble deadlock.
		stop := func(format string, args ...any) {
			t.Helper()
			cancel()
			<-done
			t.Fatalf(format, args...)
		}
		// Reads, preflight, and the record publish run one call at a time.
		calls := h.held()
		for len(calls) == 1 {
			h.release(calls[0])
			calls = h.held()
		}
		if len(calls) == 0 {
			stop("no two targets were ever in flight")
		}
		first := []string{"docdb:cluster-one", "nsg:one", "nsg:two", "pg:database"}
		if got := heldResources(calls); !slices.Equal(got, first) {
			stop("first targets in flight %v, want %v", got, first)
		}
		for {
			i := slices.IndexFunc(calls, func(c *heldCall) bool { return c.resource == "nsg:one" })
			if i < 0 {
				stop("NSG one has no call in flight: %v", heldResources(calls))
			}
			if calls[i].name == "managed-one-b" {
				break
			}
			if calls[i].name != "managed-ip" {
				stop("NSG one is serving %s before managed-one-b", calls[i].name)
			}
			h.release(calls[i])
			calls = h.held()
		}
		if got := heldResources(calls); !slices.Equal(got, first) {
			stop("after NSG one's first rule, in flight %v, want %v", got, first)
		}
		for calls = h.held(); len(calls) > 0; calls = h.held() {
			for _, c := range calls {
				h.release(c)
			}
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		assertDeviceIPs(t, e, f, "9.9.9.9", "208.67.222.222")
	})
}

// A call that never answers fails its own target when its time limit ends,
// not the action: the other targets reach the address meanwhile, and the
// retry writes nothing to them again.
func TestHungCallFailsOnlyItsTarget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, f := passFixture(t)
		a := e.Config.Actions["allow"]
		hang := true
		f.gate = func(ctx context.Context, args []string) error {
			if hang && args[0] == "postgres" && (args[3] == "create" || args[3] == "update") {
				<-ctx.Done()
				return ctx.Err()
			}
			return sleepEachCall(ctx, args)
		}
		e.State.IP = "208.67.222.222"
		start := time.Now()
		err := e.runDevices(context.Background(), "allow", a, e.State.IP, false)
		if err == nil || !strings.Contains(err.Error(), "database: ") || !strings.Contains(err.Error(), "exceeded 4m0s") {
			t.Fatal(err)
		}
		if took := time.Since(start); took < azCallTimeout || took > azCallTimeout+time.Minute {
			t.Fatalf("took %s", took)
		}
		assertDeviceIPs(t, e, f, "9.9.9.9", "208.67.222.222")
		assertList(t, f, "storage:filesaccount", "9.9.9.9", "4.2.2.0/24", "208.67.222.222")
		if got := f.docIPs(t)[deviceRuleTarget(e.Config, targetByID(a, "cluster"), e.Config.Identity).Rule]; got != "208.67.222.222" {
			t.Fatalf("DocumentDB rule at %s", got)
		}
		hang = false
		before := maps.Clone(f.writes)
		if err = e.runDevices(context.Background(), "allow", a, e.State.IP, false); err != nil {
			t.Fatal(err)
		}
		for key, n := range f.writes {
			if n != before[key] && !strings.Contains(key, ":database:") {
				t.Errorf("the retry wrote %s again", key)
			}
		}
		own := deviceRuleTarget(e.Config, targetByID(a, "database"), e.Config.Identity)
		if got := f.pg[own.Server][own.Rule].StartIP; got != "208.67.222.222" {
			t.Fatalf("PostgreSQL rule at %s", got)
		}
	})
}

// openIntents returns the operation IDs of the device and metadata intents in
// the history beside statePath that no later record closed.
func openIntents(t *testing.T, statePath string) map[string]store.HistoryRecord {
	t.Helper()
	open := map[string]store.HistoryRecord{}
	for r, err := range store.ScanHistory(store.HistoryPath(statePath)) {
		if err != nil {
			t.Fatal(err)
		}
		switch r.Status {
		case statusDeviceIntent, statusDeviceCreateIntent, statusDeviceDeleteIntent, statusMetadataIntent:
			if r.OperationID == "" {
				t.Fatalf("intent without an operation ID: %+v", r)
			}
			open[r.OperationID] = r
		case statusDeviceVerified, statusDeviceReconciled, statusDeviceSuperseded:
			if _, ok := open[r.OperationID]; !ok {
				t.Fatalf("%s for an unknown operation: %+v", r.Status, r)
			}
			delete(open, r.OperationID)
		}
	}
	return open
}

// A write whose response is lost while a sibling succeeds: what reached disk
// keeps the lost write's intent open, beside the sibling's receipt, and a
// restart from disk settles it without sending the write again.
func TestLostResponseKeepsItsIntentBesideASiblingReceipt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, f := passFixture(t)
		a := e.Config.Actions["allow"]
		f.gate = sleepEachCall
		f.failAfter = "storage:add:filesaccount"
		e.State.IP = "208.67.222.222"
		err := e.runDevices(context.Background(), "allow", a, e.State.IP, false)
		if err == nil || !strings.Contains(err.Error(), "files: ") {
			t.Fatal(err)
		}
		state, err := store.Load(e.StatePath)
		if err != nil {
			t.Fatal(err)
		}
		s := state.Action("allow")
		slot := s.SharedHistory[strings.ToLower(expectedResourceID(targetByID(a, "files"))+"#")]
		if slot == nil || slot.Pending == nil {
			t.Fatal("the lost write's intent was not saved")
		}
		if got := s.Targets["secrets"]; got == nil || got.AppliedIP != "208.67.222.222" {
			t.Fatal("the sibling's receipt was not saved")
		}
		open := openIntents(t, e.StatePath)
		if len(open) != 1 || open[slot.Pending.OperationID].Target != "files" {
			t.Fatalf("open intents %v, want only the saved files intent %s", open, slot.Pending.OperationID)
		}
		writes := f.writes["storage:add:filesaccount"]
		restarted := &Engine{Config: e.Config, State: state, StatePath: e.StatePath, Apply: true, Runner: f}
		if err = restarted.runDevices(context.Background(), "allow", a, e.State.IP, false); err != nil {
			t.Fatal(err)
		}
		if f.writes["storage:add:filesaccount"] != writes {
			t.Fatal("the landed write was sent again")
		}
		if open = openIntents(t, e.StatePath); len(open) != 0 {
			t.Fatalf("intents left open: %v", open)
		}
	})
}

// assertHistoryBacksState fails unless every intent pending in the state
// file beside statePath has its history record, and every record that closes
// an operation follows that operation's intent.
func assertHistoryBacksState(t *testing.T, statePath string) {
	t.Helper()
	intents := map[string]bool{}
	for r, err := range store.ScanHistory(store.HistoryPath(statePath)) {
		if err != nil {
			t.Fatal(err)
		}
		switch r.Status {
		case statusIntent, statusDeviceIntent, statusDeviceCreateIntent, statusDeviceDeleteIntent, statusMetadataIntent:
			intents[r.OperationID] = true
		case statusVerified, statusReconciled, statusSuperseded, statusDeviceVerified, statusDeviceReconciled, statusDeviceSuperseded:
			if r.OperationID != "" && !intents[r.OperationID] {
				t.Errorf("%s %s closes operation %s, which has no intent record", r.Target, r.Status, r.OperationID)
			}
		}
	}
	state, err := store.Load(statePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range state.Actions {
		for key, slot := range a.SharedHistory {
			if slot.Pending != nil && !intents[slot.Pending.OperationID] {
				t.Errorf("saved intent %s for %s has no history record", slot.Pending.OperationID, key)
			}
		}
		for id, target := range a.Targets {
			if target.PendingChange != nil && !intents[target.PendingChange.OperationID] {
				t.Errorf("saved intent %s for target %s has no history record", target.PendingChange.OperationID, id)
			}
		}
	}
}

// A failed local write admits no further target. Items already in flight
// finish; targets not yet started send no write. A save that a sibling makes
// afterwards never holds an intent without its history record, so a restart
// from disk never closes an operation that history does not show.
func TestFailedLocalWriteStopsAdmission(t *testing.T) {
	for _, c := range []struct {
		name, failed string
		drained      []string
		fail         func(e *Engine) // makes one local write at the failed target fail once
	}{
		{"state save at an NSG intent", "two", []string{"nsg:update:one:managed-ip", ":database:", "docdb:put:"}, func(e *Engine) {
			slot, failed := expectedResourceID(targetByID(e.Config.Actions["allow"], "two"))+"#", false
			e.Save = func(s *store.State) error {
				if !failed && e.pendingWrite("allow", slot) != nil {
					failed = true
					return errors.New("disk full")
				}
				return store.Save(e.StatePath, s)
			}
		}},
		{"history append at a database intent", "database", []string{"nsg:update:one:managed-ip", "nsg:update:two:managed-ip", "docdb:put:"}, func(e *Engine) {
			failed := false
			e.History = func(r store.HistoryRecord) error {
				if !failed && r.Status == statusIntent && strings.Contains(r.ResourceID, "/flexibleServers/") {
					failed = true
					return errors.New("disk full")
				}
				return store.AppendHistory(store.HistoryPath(e.StatePath), r)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, f := passFixture(t)
				a := e.Config.Actions["allow"]
				f.gate = sleepEachCall
				c.fail(e)
				before := maps.Clone(f.writes)
				e.State.IP = "208.67.222.222"
				err := e.runDevices(context.Background(), "allow", a, e.State.IP, false)
				if err == nil || !strings.Contains(err.Error(), c.failed+": ") || !strings.Contains(err.Error(), "disk full") || !errors.Is(err, errAdmissionStopped) {
					t.Fatal(err)
				}
				changed := func(part string) bool {
					for key, n := range f.writes {
						if n != before[key] && strings.Contains(key, part) {
							return true
						}
					}
					return false
				}
				for _, part := range c.drained {
					if !changed(part) {
						t.Errorf("in-flight write %s did not finish", part)
					}
				}
				for _, part := range []string{"managed-one-b", "managed-one-c", "filesaccount", "secrets-vault", ":" + c.failed + ":"} {
					if changed(part) {
						t.Errorf("wrote %s after the failed write", part)
					}
				}
				assertHistoryBacksState(t, e.StatePath)
				state, err := store.Load(e.StatePath)
				if err != nil {
					t.Fatal(err)
				}
				for _, slot := range state.Action("allow").SharedHistory {
					if slot.Pending != nil && slot.Pending.Target == c.failed {
						t.Fatal("a sibling saved an intent that was never sent")
					}
				}
				restarted := &Engine{Config: e.Config, State: state, StatePath: e.StatePath, Apply: true, Runner: f}
				if err = restarted.runDevices(context.Background(), "allow", a, e.State.IP, false); err != nil {
					t.Fatal(err)
				}
				assertHistoryBacksState(t, e.StatePath)
				assertDeviceIPs(t, e, f, "9.9.9.9", "208.67.222.222")
			})
		})
	}
}

// Stopping the action while four targets are in flight and more wait returns
// at once with the stop: every in-flight call ends with the parent's
// cancellation, not its own time limit, no waiting target starts, and the
// pass does not reload the registry.
func TestStopDuringPassStartsNothingMore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, f := passFixture(t)
		var h heldCalls
		f.gate = h.gate
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		e.State.IP = "208.67.222.222"
		done := make(chan error, 1)
		go func() { done <- e.runDevices(ctx, "allow", e.Config.Actions["allow"], e.State.IP, false) }()
		calls := h.held()
		for len(calls) == 1 {
			h.release(calls[0])
			calls = h.held()
		}
		if len(calls) != maxTargetsInFlight {
			t.Fatalf("%d targets in flight, want %d", len(calls), maxTargetsInFlight)
		}
		stopped := time.Now()
		cancel()
		synctest.Wait()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "exceeded") {
				t.Errorf("stopped pass returned %v", err)
			}
		default:
			t.Error("the pass did not return when stopped")
			for _, c := range h.held() {
				h.release(c)
			}
			<-done
		}
		if took := time.Since(stopped); took != 0 {
			t.Errorf("the stop took %s of fake time", took)
		}
		if late := h.held(); len(late) > len(calls) {
			t.Errorf("calls started after the stop: %v", heldResources(late[len(calls):]))
		}
	})
}

// A DocumentDB write that Azure never finishes is bounded by the wait's own
// limit, well inside the action's timeout, and fails only its target.
func TestStuckDocumentDBWaitHasItsOwnDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, f := passFixture(t)
		f.cluster().lag = math.MaxInt
		ctx, cancel := context.WithTimeout(context.Background(), 900*time.Second) // the default action timeout
		defer cancel()
		e.State.IP = "208.67.222.222"
		start := time.Now()
		err := e.runDevices(ctx, "allow", e.Config.Actions["allow"], e.State.IP, false)
		if !errors.Is(err, errDocumentDBTimeout) || !strings.Contains(err.Error(), "cluster: ") || !strings.Contains(err.Error(), "still InProgress") {
			t.Fatal(err)
		}
		if took := time.Since(start); ctx.Err() != nil || took > azCallTimeout+time.Minute {
			t.Fatalf("took %s", took)
		}
		assertDeviceIPs(t, e, f, "9.9.9.9", "208.67.222.222")
	})
}

// A registry tag intent whose state save failed was never sent. Its address
// must not count as this identity's after a restart: here it is also a source
// someone allowed by hand, which the next run must keep.
func TestUnsentTagIntentProvesNoOwnership(t *testing.T) {
	e, f := deviceFixture(t)
	driveDevice(t, e, "8.8.4.4")
	for _, n := range f.nsgs {
		n.Rules[0].Sources = append(n.Rules[0].Sources, "1.1.1.1")
	}
	a := e.Config.Actions["allow"]
	ownTag, failSave := deviceTag(a, e.Config.Identity, false), false
	e.History = func(r store.HistoryRecord) error {
		failSave = failSave || r.Status == statusMetadataIntent && strings.EqualFold(r.Tag, ownTag)
		return store.AppendHistory(store.HistoryPath(e.StatePath), r)
	}
	e.Save = func(s *store.State) error {
		if failSave {
			return errors.New("disk full")
		}
		return store.Save(e.StatePath, s)
	}
	e.State.IP = "1.1.1.1"
	if err := e.runDevices(context.Background(), "allow", a, "1.1.1.1", false); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatal(err)
	}
	state, err := store.Load(e.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	state.IP = "8.8.4.4"
	restarted := &Engine{Config: e.Config, State: state, StatePath: e.StatePath, Apply: true, Runner: f}
	if err = restarted.runDevices(context.Background(), "allow", a, "8.8.4.4", false); err != nil {
		t.Fatal(err)
	}
	assertDeviceIPs(t, e, f, "9.9.9.9", "8.8.4.4", "1.1.1.1")
}

func TestNestedPassPreservesOuterPass(t *testing.T) {
	e := &Engine{Apply: true}
	err := e.eachTarget(t.Context(), []config.Target{{ID: "outer", Kind: config.KindNSG, NSG: "one"}}, func(ctx context.Context, _ config.Target) error {
		outer := e.pass
		if err := e.eachTarget(ctx, nil, nil); err == nil || e.pass != outer {
			return errors.New("nested pass must fail without replacing the active pass")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A preview must stay serial even while an item releases the pass lock.
func TestPreviewKeepsProfileOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := &Engine{}
		targets := []config.Target{
			{ID: "first", Kind: config.KindNSG, NSG: "a"},
			{ID: "second", Kind: config.KindNSG, NSG: "b"},
			{ID: "third", Kind: config.KindNSG, NSG: "a"},
		}
		var events []string
		err := e.eachTarget(t.Context(), targets, func(_ context.Context, target config.Target) error {
			events = append(events, target.ID)
			e.waitForAzure(func() { time.Sleep(time.Second) })
			events = append(events, "done")
			return nil
		})
		want := []string{"first", "done", "second", "done", "third", "done"}
		if err != nil || !slices.Equal(events, want) {
			t.Fatalf("preview events %v, error %v", events, err)
		}
	})
}

// A shorter parent deadline must not be reported as a four-minute CLI timeout.
func TestActionDeadlineDrainsPass(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := &Engine{Apply: true, Runner: runnerFunc(func(ctx context.Context, _ string, _, _ []string) ([]byte, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		targets := []config.Target{{ID: "first", Kind: config.KindNSG, NSG: "a"}, {ID: "later", Kind: config.KindNSG, NSG: "A"}}
		var started []string
		err := e.eachTarget(ctx, targets, func(ctx context.Context, t config.Target) error {
			started = append(started, t.ID)
			_, err := e.az(ctx, config.ActionConfig{}, []string{"version"})
			return err
		})
		if !errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "Azure CLI call exceeded") || !slices.Equal(started, []string{"first"}) {
			t.Fatalf("started %v, error %v", started, err)
		}
		if e.pass != nil {
			t.Fatal("finished pass still attached to engine")
		}
	})
}
