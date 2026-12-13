package auth

import (
	"context"
	"net/http"
	"strconv"
	"testing"
	"time"

	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/executor"
)

func TestSoonestResetSelectorPicksEarliestSecondaryReset(t *testing.T) {
	now := time.Date(2026, 11, 23, 1, 0, 0, 0, time.UTC)
	tracker := NewQuotaResetTracker()
	tracker.Set("auth-a", QuotaResetInfo{
		SecondaryResetAt: now.Add(6 * 24 * time.Hour),
		PrimaryResetAt:   now.Add(4 * time.Hour),
		UpdatedAt:        now,
	})
	tracker.Set("auth-b", QuotaResetInfo{
		SecondaryResetAt: now.Add(36 * time.Hour),
		PrimaryResetAt:   now.Add(5 * time.Hour),
		UpdatedAt:        now,
	})
	tracker.Set("auth-c", QuotaResetInfo{
		SecondaryResetAt: now.Add(72 * time.Hour),
		PrimaryResetAt:   now.Add(2 * time.Hour),
		UpdatedAt:        now,
	})

	sel := &SoonestResetSelector{
		tracker: tracker,
		now:     func() time.Time { return now },
	}
	auths := []*Auth{
		{ID: "auth-a", Provider: "codex"},
		{ID: "auth-b", Provider: "codex"},
		{ID: "auth-c", Provider: "codex"},
	}

	picked, err := sel.Pick(context.Background(), "codex", "gpt-6.2-sol", cliproxyexecutor.Options{}, auths)
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "auth-b" {
		t.Fatalf("Pick() = %q, want auth-b (soonest secondary reset)", picked.ID)
	}
}

func TestSoonestResetSelectorFailsOverWhenSoonestOnCooldownOrLimitReached(t *testing.T) {
	now := time.Date(2026, 11, 23, 1, 0, 0, 0, time.UTC)
	tracker := NewQuotaResetTracker()
	tracker.Set("auth-a", QuotaResetInfo{
		SecondaryResetAt: now.Add(12 * time.Hour),
		LimitReached:     true,
		UpdatedAt:        now,
	})
	tracker.Set("auth-b", QuotaResetInfo{
		SecondaryResetAt: now.Add(24 * time.Hour),
		UpdatedAt:        now,
	})
	tracker.Set("auth-c", QuotaResetInfo{
		SecondaryResetAt: now.Add(48 * time.Hour),
		UpdatedAt:        now,
	})

	sel := &SoonestResetSelector{
		tracker: tracker,
		now:     func() time.Time { return now },
	}

	// auth-a is limit-reached, auth-b is on cooldown -> must pick auth-c.
	auths := []*Auth{
		{ID: "auth-a", Provider: "codex"},
		{
			ID:             "auth-b",
			Provider:       "codex",
			Unavailable:    true,
			NextRetryAfter: now.Add(30 * time.Minute),
			Quota:          QuotaState{Exceeded: true, NextRecoverAt: now.Add(30 * time.Minute)},
		},
		{ID: "auth-c", Provider: "codex"},
	}

	picked, err := sel.Pick(context.Background(), "codex", "gpt-6.2-sol", cliproxyexecutor.Options{}, auths)
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "auth-c" {
		t.Fatalf("Pick() = %q, want auth-c", picked.ID)
	}
}

func TestSoonestResetSelectorPrimaryTieBreakerAndFallback(t *testing.T) {
	now := time.Date(2026, 11, 23, 1, 0, 0, 0, time.UTC)
	tracker := NewQuotaResetTracker()
	sameWeekly := now.Add(48 * time.Hour)
	tracker.Set("auth-a", QuotaResetInfo{
		SecondaryResetAt: sameWeekly,
		PrimaryResetAt:   now.Add(4 * time.Hour),
		UpdatedAt:        now,
	})
	tracker.Set("auth-b", QuotaResetInfo{
		SecondaryResetAt: sameWeekly,
		PrimaryResetAt:   now.Add(90 * time.Minute),
		UpdatedAt:        now,
	})
	// Expired secondary reset on auth-c should be ignored.
	tracker.Set("auth-c", QuotaResetInfo{
		SecondaryResetAt: now.Add(-1 * time.Hour),
		PrimaryResetAt:   now.Add(30 * time.Minute),
		UpdatedAt:        now,
	})

	sel := &SoonestResetSelector{
		tracker: tracker,
		now:     func() time.Time { return now },
	}
	auths := []*Auth{
		{ID: "auth-a", Provider: "codex"},
		{ID: "auth-b", Provider: "codex"},
		{ID: "auth-c", Provider: "codex"},
	}

	picked, err := sel.Pick(context.Background(), "codex", "gpt-6.2-sol", cliproxyexecutor.Options{}, auths)
	if err != nil {
		t.Fatalf("Pick() error = %v", err)
	}
	if picked.ID != "auth-b" {
		t.Fatalf("Pick() = %q, want auth-b (tied weekly, earlier primary)", picked.ID)
	}
}

func TestSoonestResetSelectorWorksWithSessionAffinity(t *testing.T) {
	now := time.Now()
	tracker := NewQuotaResetTracker()
	tracker.Set("auth-a", QuotaResetInfo{SecondaryResetAt: now.Add(5 * 24 * time.Hour), UpdatedAt: now})
	tracker.Set("auth-b", QuotaResetInfo{SecondaryResetAt: now.Add(24 * time.Hour), UpdatedAt: now})

	base := NewSoonestResetSelector(tracker)
	sticky := NewSessionAffinitySelectorWithConfig(SessionAffinityConfig{
		Fallback: base,
		TTL:      time.Hour,
	})
	defer sticky.Stop()

	auths := []*Auth{
		{ID: "auth-a", Provider: "codex"},
		{ID: "auth-b", Provider: "codex"},
	}

	opts1 := cliproxyexecutor.Options{Headers: http.Header{"Session-Id": []string{"sess-1"}}}
	first, err := sticky.Pick(context.Background(), "codex", "gpt-6.2-sol", opts1, auths)
	if err != nil || first.ID != "auth-b" {
		t.Fatalf("first pick = %v, err=%v; want auth-b", first, err)
	}

	// Even if auth-a now resets sooner, sess-1 stays pinned to auth-b for prompt caching.
	tracker.Set("auth-a", QuotaResetInfo{SecondaryResetAt: now.Add(6 * time.Hour), UpdatedAt: now})
	pinned, err := sticky.Pick(context.Background(), "codex", "gpt-6.2-sol", opts1, auths)
	if err != nil || pinned.ID != "auth-b" {
		t.Fatalf("pinned pick = %v, err=%v; want auth-b", pinned, err)
	}

	// A brand new session picks auth-a (the new soonest-reset account).
	opts2 := cliproxyexecutor.Options{Headers: http.Header{"Session-Id": []string{"sess-2"}}}
	second, err := sticky.Pick(context.Background(), "codex", "gpt-6.2-sol", opts2, auths)
	if err != nil || second.ID != "auth-a" {
		t.Fatalf("second session pick = %v, err=%v; want auth-a", second, err)
	}
}

func TestQuotaResetTrackerUpdateFromCodexHeaders(t *testing.T) {
	now := time.Date(2026, 11, 23, 1, 0, 0, 0, time.UTC)
	secUnix := now.Add(72 * time.Hour).Unix()
	priUnix := now.Add(3 * time.Hour).Unix()

	headers := http.Header{}
	headers.Set("x-codex-secondary-reset-at", strconv.FormatInt(secUnix, 10))
	headers.Set("x-codex-primary-reset-at", strconv.FormatInt(priUnix, 10))
	headers.Set("x-codex-secondary-used-percent", "42")
	headers.Set("x-codex-primary-used-percent", "15")

	tracker := NewQuotaResetTracker()
	if ok := tracker.UpdateFromCodexHeaders("auth-1", headers, now); !ok {
		t.Fatal("UpdateFromCodexHeaders() = false, want true")
	}

	info, ok := tracker.Get("auth-1")
	if !ok {
		t.Fatal("Get(auth-1) = false, want true")
	}
	if info.SecondaryResetAt.Unix() != secUnix {
		t.Fatalf("SecondaryResetAt = %d, want %d", info.SecondaryResetAt.Unix(), secUnix)
	}
	if info.PrimaryResetAt.Unix() != priUnix {
		t.Fatalf("PrimaryResetAt = %d, want %d", info.PrimaryResetAt.Unix(), priUnix)
	}
	if info.SecondaryUsedPct != 42 || info.PrimaryUsedPct != 15 || info.LimitReached {
		t.Fatalf("unexpected usage info: %+v", info)
	}
}
