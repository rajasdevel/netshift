package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// A parent deadline can expire while a child process is shutting down.
// WithTimeoutCause keeps the deadline that fired first.
var (
	errAzureCallTimeout   = fmt.Errorf("Azure CLI call exceeded %s: %w", azCallTimeout, context.DeadlineExceeded)
	errDocumentDBTimeout  = fmt.Errorf("DocumentDB wait exceeded %s: %w", azCallTimeout, context.DeadlineExceeded)
	errAzureActionTimeout = fmt.Errorf("Azure action timed out: %w", context.DeadlineExceeded)
	errAzureLogin         = errors.New("Azure CLI sign-in required. Run az login as the service user, then check doctor --azure")
)

// Replace known interactive sign-in failures before they reach logs or state.
// Other failures, including permission errors, keep their original detail.
func azureCLIError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		switch cause := context.Cause(ctx); cause {
		case errAzureCallTimeout, errDocumentDBTimeout, errAzureActionTimeout:
			return cause
		}
	}
	msg := err.Error()
	for _, marker := range []string{"AADSTS50173:", "AADSTS700082:", "AADSTS70043:", "Please run 'az login' to setup account"} {
		if strings.Contains(msg, marker) {
			return errAzureLogin
		}
	}
	return err
}

// stageTimer returns a function that ends the previous stage and starts the
// next one. Call it only on the coordinator, with fixed labels. Passing ""
// finishes the last stage, including on early returns.
func (e *Engine) stageTimer() func(string) {
	if !e.Verbose {
		return func(string) {}
	}
	var stage string
	var start time.Time
	return func(next string) {
		now := time.Now()
		if stage != "" {
			e.Log.Log("azure_stage", map[string]any{"stage": stage, "elapsed_ms": now.Sub(start).Milliseconds()})
		}
		stage, start = next, now
	}
}
