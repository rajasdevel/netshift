package engine

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/rajasdevel/netshift/internal/config"
)

const maxTargetsInFlight = 4

// One caller owns an Engine. Only eachTarget introduces concurrent work.
// The scheduler and its workers hold mu whenever they touch local state,
// including the interval from recording an intent through saving it.
// Only workers may call az during a pass. Across an Azure wait, a worker
// can rely on the read-only registry and its own target and resource slots.
// Other mutable state may have changed while the lock was released.
type targetPass struct {
	mu          sync.Mutex
	writeFailed bool // sticky after a failed save or history append
}

// waitForAzure lets other targets progress during a CLI call or poll delay.
// wait must not access mutable engine state. Outside a pass there are no peers.
func (e *Engine) waitForAzure(wait func()) {
	if p := e.pass; p != nil {
		p.mu.Unlock()
		defer p.mu.Lock()
	}
	wait()
}

// eachTarget admits the earliest listed target whose resource is free.
// Cancellation or a local write failure stops admission. Workers already
// admitted finish, and errors are reported in profile order.
func (e *Engine) eachTarget(ctx context.Context, targets []config.Target, item func(context.Context, config.Target) error) error {
	if e.pass != nil {
		return errors.New("nested target pass")
	}
	limit := maxTargetsInFlight
	if !e.Apply {
		limit = 1 // Keep preview output in profile order.
	}
	p := &targetPass{}
	e.pass = p
	defer func() { e.pass = nil }()
	p.mu.Lock()
	defer p.mu.Unlock()
	finished := sync.NewCond(&p.mu)

	// Clear a target's key on admission. A busy resource can block several
	// rules, so compute its case-folded key only once per target.
	pending := make([]string, len(targets))
	for i, t := range targets {
		pending[i] = targetResource(t)
	}
	busy := make(map[string]bool)
	errs := make([]error, len(targets))
	remaining := len(targets)
	available := func(key string) bool { return key != "" && !busy[key] }
	for {
		for len(busy) < limit && !p.writeFailed && ctx.Err() == nil {
			i := slices.IndexFunc(pending, available)
			if i < 0 {
				break
			}
			t, key := targets[i], pending[i]
			pending[i] = ""
			remaining--
			busy[key] = true
			go func() {
				p.mu.Lock()
				defer p.mu.Unlock()
				if err := item(ctx, t); err != nil {
					errs[i] = fmt.Errorf("%s: %w", t.ID, err)
				}
				delete(busy, key)
				finished.Signal()
			}()
		}
		if len(busy) == 0 {
			break
		}
		finished.Wait()
	}
	if remaining > 0 {
		err := ctx.Err()
		if err == nil {
			err = errors.New("a local state or history write failed; later targets were not started")
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// targetResource is the case-folded Azure resource that t's item changes: an
// NSG rule's NSG, a database rule's server, or a list's account or vault.
func targetResource(t config.Target) string {
	if t.Kind == config.KindNSG {
		return strings.ToLower(config.NSGResourceID(t))
	}
	return strings.ToLower(strings.TrimSuffix(expectedResourceID(t), "/"+t.Rule))
}
