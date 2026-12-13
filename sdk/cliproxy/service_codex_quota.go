package cliproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v7/internal/runtime/executor/helps"
	coreauth "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/auth"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/config"
	log "github.com/sirupsen/logrus"
)

const (
	codexQuotaRefreshInterval = 5 * time.Minute
	codexQuotaRequestTimeout  = 10 * time.Second
	codexWhamUsageURL         = "https://chatgpt.com/backend-api/wham/usage"
	codexQuotaUserAgent       = "codex_cli_rs/0.163.0"
)

var codexQuotaUpdaterOnce sync.Once

type codexWhamUsageResponse struct {
	PlanType  string `json:"plan_type"`
	RateLimit struct {
		Allowed         bool `json:"allowed"`
		LimitReached    bool `json:"limit_reached"`
		PrimaryWindow   *codexWhamWindow `json:"primary_window"`
		SecondaryWindow *codexWhamWindow `json:"secondary_window"`
	} `json:"rate_limit"`
}

type codexWhamWindow struct {
	UsedPercent       int   `json:"used_percent"`
	LimitWindowSec    int64 `json:"limit_window_seconds"`
	ResetAfterSeconds int64 `json:"reset_after_seconds"`
	ResetAt           int64 `json:"reset_at"`
}

// StartCodexQuotaUpdater starts a background worker that periodically queries
// Codex OAuth accounts' quota reset windows (/backend-api/wham/usage) so
// soonest-reset routing has accurate reset times from startup onward.
func (s *Service) StartCodexQuotaUpdater(ctx context.Context) {
	if s == nil {
		return
	}
	codexQuotaUpdaterOnce.Do(func() {
		go s.runCodexQuotaUpdater(ctx)
	})
}

func (s *Service) runCodexQuotaUpdater(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}

	ticker := time.NewTicker(codexQuotaRefreshInterval)
	defer ticker.Stop()

	log.Infof("periodic Codex quota reset refresh started (interval=%s)", codexQuotaRefreshInterval)
	s.refreshCodexQuotas(ctx, "startup Codex quota reset refresh")

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.refreshCodexQuotas(ctx, "periodic Codex quota reset refresh")
		}
	}
}

func (s *Service) refreshCodexQuotas(ctx context.Context, label string) {
	if s == nil || s.coreManager == nil {
		return
	}

	s.cfgMu.RLock()
	cfg := s.cfg
	s.cfgMu.RUnlock()

	auths := s.coreManager.List()
	var targets []*coreauth.Auth
	for _, item := range auths {
		if item == nil || item.ID == "" {
			continue
		}
		auth, ok := s.coreManager.GetByID(item.ID)
		if !ok || auth == nil || auth.Disabled {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(auth.Provider), "codex") {
			continue
		}
		// Only OAuth Codex credentials have a ChatGPT wham/usage quota endpoint.
		if auth.Attributes != nil && strings.TrimSpace(auth.Attributes["api_key"]) != "" {
			continue
		}
		if auth.Metadata == nil {
			continue
		}
		token, _ := auth.Metadata["access_token"].(string)
		if strings.TrimSpace(token) == "" {
			continue
		}
		targets = append(targets, auth)
	}
	if len(targets) == 0 {
		return
	}

	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		summaries []string
	)
	for _, target := range targets {
		auth := target
		wg.Add(1)
		go func() {
			defer wg.Done()
			info, err := fetchCodexQuotaReset(ctx, cfg, auth)
			if err != nil {
				log.Debugf("%s: failed for auth %s: %v", label, auth.ID, err)
				return
			}
			coreauth.DefaultQuotaResetTracker().Set(auth.ID, info)

			secSummary := "none"
			if !info.SecondaryResetAt.IsZero() {
				secSummary = fmt.Sprintf("%s (%d%%)", info.SecondaryResetAt.UTC().Format(time.RFC3339), info.SecondaryUsedPct)
			}
			priSummary := "none"
			if !info.PrimaryResetAt.IsZero() {
				priSummary = fmt.Sprintf("%s (%d%%)", info.PrimaryResetAt.UTC().Format(time.RFC3339), info.PrimaryUsedPct)
			}
			mu.Lock()
			summaries = append(summaries, fmt.Sprintf("%s[7d=%s,5h=%s,limited=%t]", auth.ID, secSummary, priSummary, info.LimitReached))
			mu.Unlock()
		}()
	}
	wg.Wait()

	if len(summaries) > 0 {
		log.Infof("%s completed (%d/%d auths): %s", label, len(summaries), len(targets), strings.Join(summaries, "; "))
	}
}

func fetchCodexQuotaReset(ctx context.Context, cfg *config.Config, auth *coreauth.Auth) (coreauth.QuotaResetInfo, error) {
	reqCtx, cancel := context.WithTimeout(ctx, codexQuotaRequestTimeout)
	defer cancel()

	token, _ := auth.Metadata["access_token"].(string)
	token = strings.TrimSpace(token)
	if token == "" {
		return coreauth.QuotaResetInfo{}, fmt.Errorf("missing access_token")
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, codexWhamUsageURL, nil)
	if err != nil {
		return coreauth.QuotaResetInfo{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", codexQuotaUserAgent)
	if acctID, _ := auth.Metadata["account_id"].(string); strings.TrimSpace(acctID) != "" {
		req.Header.Set("Chatgpt-Account-Id", strings.TrimSpace(acctID))
	}

	httpClient := helps.NewUtlsHTTPClient(reqCtx, cfg, auth, codexQuotaRequestTimeout)
	resp, err := httpClient.Do(req)
	if err != nil {
		return coreauth.QuotaResetInfo{}, err
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return coreauth.QuotaResetInfo{}, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return coreauth.QuotaResetInfo{}, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}

	var parsed codexWhamUsageResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return coreauth.QuotaResetInfo{}, err
	}

	now := time.Now().UTC()
	info := coreauth.QuotaResetInfo{
		LimitReached: parsed.RateLimit.LimitReached || !parsed.RateLimit.Allowed,
		UpdatedAt:    now,
	}
	if w := parsed.RateLimit.PrimaryWindow; w != nil {
		info.PrimaryUsedPct = w.UsedPercent
		if w.ResetAt > 0 {
			info.PrimaryResetAt = time.Unix(w.ResetAt, 0).UTC()
		} else if w.ResetAfterSeconds > 0 {
			info.PrimaryResetAt = now.Add(time.Duration(w.ResetAfterSeconds) * time.Second)
		}
	}
	if w := parsed.RateLimit.SecondaryWindow; w != nil {
		info.SecondaryUsedPct = w.UsedPercent
		if w.ResetAt > 0 {
			info.SecondaryResetAt = time.Unix(w.ResetAt, 0).UTC()
		} else if w.ResetAfterSeconds > 0 {
			info.SecondaryResetAt = now.Add(time.Duration(w.ResetAfterSeconds) * time.Second)
		}
	}
	return info, nil
}
