package auth

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/executor"
)

// QuotaResetInfo holds the latest observed quota reset timestamps and usage
// percentages for an auth credential (e.g., Codex 5h primary & 7d secondary windows).
type QuotaResetInfo struct {
	PrimaryResetAt   time.Time
	PrimaryUsedPct   int
	SecondaryResetAt time.Time
	SecondaryUsedPct int
	LimitReached     bool
	UpdatedAt        time.Time
}

// QuotaResetTracker stores per-auth quota reset windows in memory so routing
// selectors such as SoonestResetSelector can prefer credentials whose quota
// window expires soonest.
type QuotaResetTracker struct {
	mu      sync.RWMutex
	entries map[string]QuotaResetInfo
}

var defaultQuotaResetTracker = NewQuotaResetTracker()

// DefaultQuotaResetTracker returns the process-wide quota reset tracker.
func DefaultQuotaResetTracker() *QuotaResetTracker {
	return defaultQuotaResetTracker
}

// NewQuotaResetTracker creates an empty QuotaResetTracker.
func NewQuotaResetTracker() *QuotaResetTracker {
	return &QuotaResetTracker{
		entries: make(map[string]QuotaResetInfo),
	}
}

// Set stores or replaces the quota reset snapshot for authID.
func (t *QuotaResetTracker) Set(authID string, info QuotaResetInfo) {
	if t == nil {
		return
	}
	authID = strings.TrimSpace(authID)
	if authID == "" {
		return
	}
	if info.UpdatedAt.IsZero() {
		info.UpdatedAt = time.Now()
	}
	t.mu.Lock()
	if t.entries == nil {
		t.entries = make(map[string]QuotaResetInfo)
	}
	t.entries[authID] = info
	t.mu.Unlock()
}

// Get returns the recorded QuotaResetInfo for authID if present.
func (t *QuotaResetTracker) Get(authID string) (QuotaResetInfo, bool) {
	if t == nil {
		return QuotaResetInfo{}, false
	}
	authID = strings.TrimSpace(authID)
	if authID == "" {
		return QuotaResetInfo{}, false
	}
	t.mu.RLock()
	info, ok := t.entries[authID]
	t.mu.RUnlock()
	return info, ok
}

// Delete removes any stored reset info for authID.
func (t *QuotaResetTracker) Delete(authID string) {
	if t == nil {
		return
	}
	authID = strings.TrimSpace(authID)
	if authID == "" {
		return
	}
	t.mu.Lock()
	delete(t.entries, authID)
	t.mu.Unlock()
}

// Reset clears all tracked entries (primarily for tests).
func (t *QuotaResetTracker) Reset() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.entries = make(map[string]QuotaResetInfo)
	t.mu.Unlock()
}

// UpdateFromCodexHeaders passively extracts Codex rate-limit window headers
// (x-codex-primary-*, x-codex-secondary-*) from an upstream HTTP response and
// merges them into the tracker for authID.
func (t *QuotaResetTracker) UpdateFromCodexHeaders(authID string, headers http.Header, now time.Time) bool {
	if t == nil || headers == nil {
		return false
	}
	authID = strings.TrimSpace(authID)
	if authID == "" {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}

	primaryReset, hasPrimaryReset := parseCodexResetHeader(headers, "x-codex-primary-reset-at", "x-codex-primary-reset-after-seconds", now)
	secondaryReset, hasSecondaryReset := parseCodexResetHeader(headers, "x-codex-secondary-reset-at", "x-codex-secondary-reset-after-seconds", now)
	primaryUsed, hasPrimaryUsed := parseHeaderInt(headers, "x-codex-primary-used-percent")
	secondaryUsed, hasSecondaryUsed := parseHeaderInt(headers, "x-codex-secondary-used-percent")

	if !hasPrimaryReset && !hasSecondaryReset && !hasPrimaryUsed && !hasSecondaryUsed {
		return false
	}

	t.mu.Lock()
	if t.entries == nil {
		t.entries = make(map[string]QuotaResetInfo)
	}
	info := t.entries[authID]
	if hasPrimaryReset {
		info.PrimaryResetAt = primaryReset
	}
	if hasSecondaryReset {
		info.SecondaryResetAt = secondaryReset
	}
	if hasPrimaryUsed {
		info.PrimaryUsedPct = primaryUsed
	}
	if hasSecondaryUsed {
		info.SecondaryUsedPct = secondaryUsed
	}
	if hasPrimaryUsed || hasSecondaryUsed {
		info.LimitReached = (info.PrimaryUsedPct >= 100 && info.PrimaryResetAt.After(now)) ||
			(info.SecondaryUsedPct >= 100 && info.SecondaryResetAt.After(now))
	}
	info.UpdatedAt = now
	t.entries[authID] = info
	t.mu.Unlock()
	return true
}

func parseCodexResetHeader(headers http.Header, resetAtHeader, resetAfterHeader string, now time.Time) (time.Time, bool) {
	if raw := strings.TrimSpace(headers.Get(resetAtHeader)); raw != "" {
		if sec, err := strconv.ParseInt(raw, 10, 64); err == nil && sec > 0 {
			return time.Unix(sec, 0).UTC(), true
		}
		if parsed, err := time.Parse(time.RFC3339, raw); err == nil {
			return parsed.UTC(), true
		}
	}
	if raw := strings.TrimSpace(headers.Get(resetAfterHeader)); raw != "" {
		if sec, err := strconv.ParseFloat(raw, 64); err == nil && sec > 0 {
			return now.Add(time.Duration(sec * float64(time.Second))).UTC(), true
		}
	}
	return time.Time{}, false
}

func parseHeaderInt(headers http.Header, name string) (int, bool) {
	raw := strings.TrimSpace(headers.Get(name))
	if raw == "" {
		return 0, false
	}
	if v, err := strconv.Atoi(raw); err == nil {
		return v, true
	}
	if f, err := strconv.ParseFloat(raw, 64); err == nil {
		return int(f), true
	}
	return 0, false
}

// SoonestResetSelector selects the available credential whose quota window
// resets soonest so expiring subscription tokens are burned before they reset.
//
// Ranking among available credentials (after priority & websocket filtering):
//  1. Credentials not currently flagged as limit-reached precede exhausted ones.
//  2. Earliest active secondary (weekly) reset timestamp wins.
//  3. Tie-breaker: earliest active primary (5h) reset timestamp wins.
//  4. Final tie-breaker: deterministic lexical auth ID (fill-first behavior).
type SoonestResetSelector struct {
	tracker *QuotaResetTracker
	now     func() time.Time
}

// NewSoonestResetSelector constructs a SoonestResetSelector backed by tracker.
// When tracker is nil, DefaultQuotaResetTracker() is used.
func NewSoonestResetSelector(tracker *QuotaResetTracker) *SoonestResetSelector {
	return &SoonestResetSelector{tracker: tracker}
}

// Pick chooses the available auth with the soonest upcoming quota reset.
func (s *SoonestResetSelector) Pick(ctx context.Context, provider, model string, opts cliproxyexecutor.Options, auths []*Auth) (*Auth, error) {
	_ = opts
	now := time.Now()
	if s != nil && s.now != nil {
		now = s.now()
	}
	available, err := getAvailableAuths(auths, provider, model, now)
	if err != nil {
		return nil, err
	}
	available = preferCodexWebsocketAuths(ctx, provider, available)
	if len(available) == 1 {
		return available[0], nil
	}

	tracker := defaultQuotaResetTracker
	if s != nil && s.tracker != nil {
		tracker = s.tracker
	}

	best := available[0]
	bestInfo, _ := tracker.Get(best.ID)
	for i := 1; i < len(available); i++ {
		cand := available[i]
		candInfo, _ := tracker.Get(cand.ID)
		if soonestResetBetter(cand.ID, candInfo, best.ID, bestInfo, now) {
			best = cand
			bestInfo = candInfo
		}
	}

	if bestInfo.SecondaryResetAt.After(now) || bestInfo.PrimaryResetAt.After(now) {
		selectorLogEntry(ctx).Infof(
			"soonest-reset: selected auth=%s provider=%s model=%s secondary_reset=%s (%d%%) primary_reset=%s (%d%%)",
			best.ID,
			provider,
			model,
			formatResetTime(bestInfo.SecondaryResetAt, now),
			bestInfo.SecondaryUsedPct,
			formatResetTime(bestInfo.PrimaryResetAt, now),
			bestInfo.PrimaryUsedPct,
		)
	}
	return best, nil
}

const freshLimitReachedTTL = 10 * time.Minute

func isFreshLimitReached(info QuotaResetInfo, now time.Time) bool {
	if !info.LimitReached {
		return false
	}
	if !info.UpdatedAt.IsZero() && now.Sub(info.UpdatedAt) > freshLimitReachedTTL {
		return false
	}
	// If every known reset window has already passed, the limit is no longer active.
	hasFutureReset := info.PrimaryResetAt.After(now) || info.SecondaryResetAt.After(now)
	hasAnyReset := !info.PrimaryResetAt.IsZero() || !info.SecondaryResetAt.IsZero()
	if hasAnyReset && !hasFutureReset {
		return false
	}
	return true
}

func activeResetAt(t, now time.Time) (time.Time, bool) {
	if t.IsZero() || !t.After(now) {
		return time.Time{}, false
	}
	return t, true
}

func soonestResetBetter(candID string, candInfo QuotaResetInfo, bestID string, bestInfo QuotaResetInfo, now time.Time) bool {
	candLimited := isFreshLimitReached(candInfo, now)
	bestLimited := isFreshLimitReached(bestInfo, now)
	if candLimited != bestLimited {
		return !candLimited
	}

	candSec, hasCandSec := activeResetAt(candInfo.SecondaryResetAt, now)
	bestSec, hasBestSec := activeResetAt(bestInfo.SecondaryResetAt, now)
	if hasCandSec != hasBestSec {
		return hasCandSec
	}
	if hasCandSec && !candSec.Equal(bestSec) {
		return candSec.Before(bestSec)
	}

	candPri, hasCandPri := activeResetAt(candInfo.PrimaryResetAt, now)
	bestPri, hasBestPri := activeResetAt(bestInfo.PrimaryResetAt, now)
	if hasCandPri != hasBestPri {
		return hasCandPri
	}
	if hasCandPri && !candPri.Equal(bestPri) {
		return candPri.Before(bestPri)
	}

	return candID < bestID
}

func formatResetTime(t, now time.Time) string {
	if t.IsZero() || !t.After(now) {
		return "none"
	}
	return t.UTC().Format(time.RFC3339)
}
