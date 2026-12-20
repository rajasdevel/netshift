package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rajasdevel/netshift/internal/config"
	"github.com/rajasdevel/netshift/internal/store"
)

func TestAzureSetupDeadline(t *testing.T) {
	for _, tc := range []struct {
		name    string
		seconds int
		want    error
	}{
		{"action first", 60, errAzureActionTimeout},
		{"call first", 241, errAzureCallTimeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, f := deviceFixture(t)
				a := e.Config.Actions["allow"]
				a.TimeoutSeconds = tc.seconds
				f.gate = func(ctx context.Context, _ []string) error {
					<-ctx.Done()
					time.Sleep(2 * time.Second) // Simulate slow process cleanup after cancellation.
					return ctx.Err()
				}
				err := e.executeAction(t.Context(), "allow", a, store.Event{IP: "8.8.4.4"}, false)
				if !errors.Is(err, tc.want) || !errors.Is(err, context.DeadlineExceeded) || len(f.writes) != 0 {
					t.Fatalf("error %v, writes %v", err, f.writes)
				}
			})
		})
	}
}

func TestAzureLoginNoticeAndRecovery(t *testing.T) {
	e, f := deviceFixture(t)
	e.Config.Notifications = &config.NotificationConfig{Enabled: true, AfterFailures: 1, CooldownSeconds: 60}
	var notices []string
	e.Notify = func(_ context.Context, _, body string) error { notices = append(notices, body); return nil }
	f.gate = func(context.Context, []string) error { return errors.New("AADSTS50173: private-account-detail") }
	var log bytes.Buffer
	e.Log.Out = &log
	for _, ip := range []string{"8.8.4.4", "1.1.1.1"} {
		err := e.step(t.Context(), confirmed(ip), true, false)
		if !errors.Is(err, errAzureLogin) {
			t.Fatal(err)
		}
	}
	if len(notices) != 1 || !strings.Contains(notices[0], "az login") || strings.Contains(log.String()+e.State.Action("allow").LastError+notices[0], "private-account-detail") {
		t.Fatal("expected one sanitized login notice", notices)
	}
	f.gate = nil
	if err := e.step(t.Context(), confirmed("9.9.9.9"), true, false); err != nil {
		t.Fatal(err)
	}
	if len(notices) != 2 || !strings.Contains(notices[1], "recovered") {
		t.Fatal(notices)
	}
	denied := errors.New("AuthorizationFailed")
	if azureCLIError(t.Context(), denied) != denied {
		t.Fatal("permission error misclassified as login failure")
	}
}

func TestDeviceStageTimings(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, f := deviceFixture(t)
		var buf bytes.Buffer
		e.Log.Out = &buf
		f.gate = sleepEachCall
		driveDevice(t, e, "8.8.4.4")
		if strings.Contains(buf.String(), "azure_stage") {
			t.Fatal("timing without --verbose")
		}
		e.Verbose = true
		buf.Reset()
		driveDevice(t, e, "8.8.4.4")
		var stages []string
		for _, line := range bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n")) {
			var entry map[string]any
			if err := json.Unmarshal(line, &entry); err != nil {
				t.Fatal(err)
			}
			if entry["event"] != "azure_stage" {
				continue
			}
			if len(entry) != 4 || entry["time"] == nil || entry["elapsed_ms"] == nil {
				t.Fatal(entry)
			}
			if entry["stage"] == "registry" && entry["elapsed_ms"].(float64) < 1000 {
				t.Fatal(entry)
			}
			stages = append(stages, entry["stage"].(string))
		}
		if !slices.Equal(stages, []string{"registry", "ip_lists", "preflight", "publish", "reload", "targets", "verify"}) {
			t.Fatal(stages)
		}
		buf.Reset()
		f.gate = func(context.Context, []string) error { return errors.New("failed") }
		if err := e.runDevices(t.Context(), "allow", e.Config.Actions["allow"], "8.8.4.4", false); err == nil || !strings.Contains(buf.String(), `"stage":"registry"`) {
			t.Fatal("missing failed stage", err, buf.String())
		}
	})
}
