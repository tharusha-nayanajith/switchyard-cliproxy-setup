package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/auth/codex"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/misc"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/runtime/executor/helps"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/util"
	coreauth "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

//go:embed pool_dashboard.html
var poolDashboardHTML []byte

var (
	poolServerStartedAt = time.Now()
	poolTailscaleCIDR   = netip.MustParsePrefix("100.64.0.0/10")

	poolDeviceSessionsMu sync.Mutex
	poolDeviceSessions   = make(map[string]*poolDeviceLoginSession)

	poolLogLineRe = regexp.MustCompile(`^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\] \[([^\]]+)\] \[([^\]]+)\] \[([^\]]+)\] (.*)$`)
)

const (
	poolWhamUsageURL                = "https://chatgpt.com/backend-api/wham/usage"
	poolQuotaUserAgent              = "codex_cli_rs/0.163.0"
	poolQuotaTimeout                = 10 * time.Second
	poolDeviceUserCodeURL           = "https://auth.openai.com/api/accounts/deviceauth/usercode"
	poolDeviceTokenURL              = "https://auth.openai.com/api/accounts/deviceauth/token"
	poolDeviceVerificationURL       = "https://auth.openai.com/codex/device"
	poolDeviceExchangeRedirectURI   = "https://auth.openai.com/deviceauth/callback"
	poolDeviceDefaultPollInterval   = 5 * time.Second
	poolDeviceSessionTimeout        = 15 * time.Minute
)

type poolDeviceLoginSession struct {
	State           string
	UserCode        string
	VerificationURL string
	Status          string // "wait" | "ok" | "error"
	Error           string
	Email           string
	PlanType        string
	FileName        string
	CreatedAt       time.Time
	UpdatedAt       time.Time
	Cancel          context.CancelFunc
}

type poolQuotaDTO struct {
	Known            bool   `json:"known"`
	PrimaryUsedPct   int    `json:"primary_used_pct"`
	PrimaryResetAt   string `json:"primary_reset_at,omitempty"`
	SecondaryUsedPct int    `json:"secondary_used_pct"`
	SecondaryResetAt string `json:"secondary_reset_at,omitempty"`
	LimitReached     bool   `json:"limit_reached"`
	UpdatedAt        string `json:"updated_at,omitempty"`
}

type poolAccountDTO struct {
	ID                string       `json:"id"`
	Name              string       `json:"name"`
	Provider          string       `json:"provider"`
	Email             string       `json:"email"`
	AccountID         string       `json:"account_id,omitempty"`
	PlanType          string       `json:"plan_type,omitempty"`
	SubscriptionUntil string       `json:"subscription_until,omitempty"`
	Disabled          bool         `json:"disabled"`
	Unavailable       bool         `json:"unavailable"`
	Status            string       `json:"status"`
	StatusMessage     string       `json:"status_message,omitempty"`
	NextRetryAfter    string       `json:"next_retry_after,omitempty"`
	BurnRank          int          `json:"burn_rank"`
	Quota             poolQuotaDTO `json:"quota"`
}

type poolActivityDTO struct {
	Time    string `json:"time"`
	Kind    string `json:"kind"`
	Account string `json:"account,omitempty"`
	Model   string `json:"model,omitempty"`
	Detail  string `json:"detail"`
}

type poolOverviewDTO struct {
	Now            string            `json:"now"`
	UptimeSeconds  int64             `json:"uptime_seconds"`
	Proxy          map[string]any    `json:"proxy"`
	Routing        map[string]any    `json:"routing"`
	Summary        map[string]any    `json:"summary"`
	Accounts       []poolAccountDTO  `json:"accounts"`
	RecentActivity []poolActivityDTO `json:"recent_activity"`
}

func (s *Server) registerPoolDashboardRoutes() {
	if s == nil || s.engine == nil {
		return
	}
	serveHTML := func(c *gin.Context) {
		c.Header("Content-Type", "text/html; charset=utf-8")
		c.Header("Cache-Control", "no-store")
		c.Data(http.StatusOK, "text/html; charset=utf-8", poolDashboardHTML)
	}
	s.engine.GET("/pool", s.poolLocalOnlyMiddleware(), serveHTML)
	s.engine.GET("/pool/", s.poolLocalOnlyMiddleware(), serveHTML)
	s.engine.GET("/favicon.ico", func(c *gin.Context) {
		c.Header("Cache-Control", "public, max-age=86400")
		c.Data(http.StatusOK, "image/svg+xml", []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 34 34"><rect width="34" height="34" rx="9" fill="#215df5"/><path d="M6 11h6c5 0 5 12 11 12h5M6 23h6c5 0 5-12 11-12h5" stroke="white" stroke-width="3.5" fill="none"/></svg>`))
	})

	api := s.engine.Group("/pool/api", s.poolLocalOnlyMiddleware())
	{
		api.GET("/overview", s.handlePoolOverview)
		api.POST("/refresh-quotas", s.handlePoolRefreshQuotas)
		api.PATCH("/accounts/status", s.handlePoolPatchAccountStatus)
		api.DELETE("/accounts", s.handlePoolDeleteAccount)
		api.POST("/accounts/codex/device", s.handlePoolStartCodexDeviceLogin)
		api.POST("/accounts/codex/oauth", s.handlePoolStartCodexOAuth)
		api.GET("/accounts/codex/status", s.handlePoolCodexLoginStatus)
		api.PUT("/routing", s.handlePoolUpdateRouting)
	}
}

func (s *Server) poolLocalOnlyMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if !isPoolAllowedRemote(c.Request.RemoteAddr) || !isPoolAllowedIP(c.ClientIP()) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "pool dashboard is only accessible from localhost or Tailscale"})
			return
		}
		c.Next()
	}
}

func isPoolAllowedRemote(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		host = strings.TrimSpace(remoteAddr)
	}
	return isPoolAllowedIP(host)
}

func isPoolAllowedIP(raw string) bool {
	raw = strings.TrimSpace(strings.Trim(raw, "[]"))
	if raw == "" || raw == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsLoopback() || poolTailscaleCIDR.Contains(addr)
}

func (s *Server) handlePoolOverview(c *gin.Context) {
	c.JSON(http.StatusOK, s.buildPoolOverview())
}

func (s *Server) handlePoolRefreshQuotas(c *gin.Context) {
	ctx, cancel := context.WithTimeout(c.Request.Context(), 15*time.Second)
	defer cancel()
	refreshed, failed := s.refreshAllCodexQuotas(ctx)
	overview := s.buildPoolOverview()
	c.JSON(http.StatusOK, gin.H{
		"status":    "ok",
		"refreshed": refreshed,
		"failed":    failed,
		"overview":  overview,
	})
}

func (s *Server) handlePoolPatchAccountStatus(c *gin.Context) {
	if s.mgmt == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "management handler unavailable"})
		return
	}
	s.mgmt.PatchAuthFileStatus(c)
}

func (s *Server) handlePoolDeleteAccount(c *gin.Context) {
	if s.mgmt == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "management handler unavailable"})
		return
	}
	name := strings.TrimSpace(c.Query("name"))
	if name != "" {
		coreauth.DefaultQuotaResetTracker().Delete(name)
		coreauth.DefaultQuotaResetTracker().Delete(strings.ToLower(name))
	}
	s.mgmt.DeleteAuthFile(c)
}

func (s *Server) handlePoolStartCodexOAuth(c *gin.Context) {
	if s.mgmt == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "management handler unavailable"})
		return
	}
	q := c.Request.URL.Query()
	q.Set("is_webui", "true")
	c.Request.URL.RawQuery = q.Encode()
	s.mgmt.RequestCodexToken(c)
}

func (s *Server) handlePoolStartCodexDeviceLogin(c *gin.Context) {
	if s.cfg == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "server config unavailable"})
		return
	}

	httpClient := util.SetProxy(&s.cfg.SDKConfig, &http.Client{Timeout: 20 * time.Second})
	reqBody, _ := json.Marshal(map[string]string{"client_id": codex.ClientID})
	req, err := http.NewRequestWithContext(c.Request.Context(), http.MethodPost, poolDeviceUserCodeURL, bytes.NewReader(reqBody))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("failed to build device login request: %v", err)})
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": fmt.Sprintf("device code request failed: %v", err)})
		return
	}
	defer func() { _ = resp.Body.Close() }()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": fmt.Sprintf("failed reading device code response: %v", err)})
		return
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		c.JSON(http.StatusBadGateway, gin.H{"error": fmt.Sprintf("OpenAI device endpoint returned %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))})
		return
	}

	var parsed struct {
		DeviceAuthID string          `json:"device_auth_id"`
		UserCode     string          `json:"user_code"`
		UserCodeAlt  string          `json:"usercode"`
		Interval     json.RawMessage `json:"interval"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		c.JSON(http.StatusBadGateway, gin.H{"error": fmt.Sprintf("failed to parse device code response: %v", err)})
		return
	}

	userCode := strings.TrimSpace(parsed.UserCode)
	if userCode == "" {
		userCode = strings.TrimSpace(parsed.UserCodeAlt)
	}
	deviceAuthID := strings.TrimSpace(parsed.DeviceAuthID)
	if userCode == "" || deviceAuthID == "" {
		c.JSON(http.StatusBadGateway, gin.H{"error": "OpenAI device login response missing user_code or device_auth_id"})
		return
	}

	pollInterval := parsePoolDeviceInterval(parsed.Interval)
	state, err := misc.GenerateRandomState()
	if err != nil {
		state = fmt.Sprintf("dev-%d", time.Now().UnixNano())
	}

	pollCtx, cancel := context.WithTimeout(context.Background(), poolDeviceSessionTimeout)
	sess := &poolDeviceLoginSession{
		State:           state,
		UserCode:        userCode,
		VerificationURL: poolDeviceVerificationURL,
		Status:          "wait",
		CreatedAt:       time.Now(),
		UpdatedAt:       time.Now(),
		Cancel:          cancel,
	}

	poolDeviceSessionsMu.Lock()
	// Prune expired sessions older than 30 minutes
	for k, existing := range poolDeviceSessions {
		if time.Since(existing.CreatedAt) > 30*time.Minute {
			if existing.Cancel != nil {
				existing.Cancel()
			}
			delete(poolDeviceSessions, k)
		}
	}
	poolDeviceSessions[state] = sess
	poolDeviceSessionsMu.Unlock()

	go s.pollCodexDeviceSession(pollCtx, sess, deviceAuthID, userCode, pollInterval)

	c.JSON(http.StatusOK, gin.H{
		"status":           "ok",
		"state":            state,
		"user_code":        userCode,
		"verification_url": poolDeviceVerificationURL,
		"interval_seconds": int(pollInterval.Seconds()),
	})
}

func (s *Server) pollCodexDeviceSession(ctx context.Context, sess *poolDeviceLoginSession, deviceAuthID, userCode string, interval time.Duration) {
	defer func() {
		if sess.Cancel != nil {
			sess.Cancel()
		}
	}()

	httpClient := util.SetProxy(&s.cfg.SDKConfig, &http.Client{Timeout: 20 * time.Second})
	setErr := func(msg string) {
		poolDeviceSessionsMu.Lock()
		sess.Status = "error"
		sess.Error = msg
		sess.UpdatedAt = time.Now()
		poolDeviceSessionsMu.Unlock()
	}

	var tokenResp struct {
		AuthorizationCode string `json:"authorization_code"`
		CodeVerifier      string `json:"code_verifier"`
		CodeChallenge     string `json:"code_challenge"`
	}

	for {
		select {
		case <-ctx.Done():
			setErr("Device login timed out after 15 minutes")
			return
		default:
		}

		body, _ := json.Marshal(map[string]string{
			"device_auth_id": deviceAuthID,
			"user_code":      userCode,
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, poolDeviceTokenURL, bytes.NewReader(body))
		if err != nil {
			setErr(err.Error())
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")

		resp, err := httpClient.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				setErr("Device login timed out")
				return
			}
			time.Sleep(interval)
			continue
		}
		respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			time.Sleep(interval)
			continue
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if err := json.Unmarshal(respBytes, &tokenResp); err != nil {
				setErr(fmt.Sprintf("failed to decode token response: %v", err))
				return
			}
			break
		}
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound {
			select {
			case <-ctx.Done():
				setErr("Device login timed out")
				return
			case <-time.After(interval):
				continue
			}
		}
		setErr(fmt.Sprintf("OpenAI device poll failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(respBytes))))
		return
	}

	authCode := strings.TrimSpace(tokenResp.AuthorizationCode)
	verifier := strings.TrimSpace(tokenResp.CodeVerifier)
	challenge := strings.TrimSpace(tokenResp.CodeChallenge)
	if authCode == "" || verifier == "" || challenge == "" {
		setErr("OpenAI device response missing authorization_code or PKCE fields")
		return
	}

	authSvc := codex.NewCodexAuth(s.cfg)
	bundle, err := authSvc.ExchangeCodeForTokensWithRedirect(
		ctx,
		authCode,
		poolDeviceExchangeRedirectURI,
		&codex.PKCECodes{CodeVerifier: verifier, CodeChallenge: challenge},
	)
	if err != nil {
		setErr(fmt.Sprintf("Token exchange failed: %v", err))
		return
	}

	storage := authSvc.CreateTokenStorage(bundle)
	if storage == nil || strings.TrimSpace(storage.Email) == "" {
		setErr("Token storage missing account email")
		return
	}

	planType := ""
	hashAccountID := ""
	if storage.IDToken != "" {
		if claims, errParse := codex.ParseJWTToken(storage.IDToken); errParse == nil && claims != nil {
			planType = strings.TrimSpace(claims.CodexAuthInfo.ChatgptPlanType)
			if acctID := strings.TrimSpace(claims.GetAccountID()); acctID != "" {
				digest := sha256.Sum256([]byte(acctID))
				hashAccountID = hex.EncodeToString(digest[:])[:8]
			}
		}
	}

	fileName := codex.CredentialFileName(storage.Email, planType, hashAccountID, true)
	authDir := strings.TrimSpace(s.cfg.AuthDir)
	if resolved, errResolve := util.ResolveAuthDir(authDir); errResolve == nil && resolved != "" {
		authDir = resolved
	}
	if err := os.MkdirAll(authDir, 0o700); err != nil {
		setErr(fmt.Sprintf("failed to create auth dir: %v", err))
		return
	}
	fullPath := filepath.Join(authDir, fileName)
	if err := storage.SaveTokenToFile(fullPath); err != nil {
		setErr(fmt.Sprintf("failed to save credential file: %v", err))
		return
	}

	log.Infof("pool dashboard: added Codex account %s (%s) -> %s", storage.Email, planType, fileName)

	// Give file watcher a moment to load the new auth file, then fetch its live quota.
	time.Sleep(1200 * time.Millisecond)
	refreshCtx, cancelRefresh := context.WithTimeout(context.Background(), 12*time.Second)
	_, _ = s.refreshAllCodexQuotas(refreshCtx)
	cancelRefresh()

	poolDeviceSessionsMu.Lock()
	sess.Status = "ok"
	sess.Email = storage.Email
	sess.PlanType = planType
	sess.FileName = fileName
	sess.UpdatedAt = time.Now()
	poolDeviceSessionsMu.Unlock()
}

func (s *Server) handlePoolCodexLoginStatus(c *gin.Context) {
	state := strings.TrimSpace(c.Query("state"))
	if state == "" {
		c.JSON(http.StatusBadRequest, gin.H{"status": "error", "error": "state is required"})
		return
	}

	poolDeviceSessionsMu.Lock()
	sess, ok := poolDeviceSessions[state]
	var snap poolDeviceLoginSession
	if ok && sess != nil {
		snap = *sess
	}
	poolDeviceSessionsMu.Unlock()

	if ok {
		c.JSON(http.StatusOK, gin.H{
			"status":    snap.Status,
			"error":     snap.Error,
			"email":     snap.Email,
			"plan_type": snap.PlanType,
			"file_name": snap.FileName,
		})
		return
	}

	if s.mgmt == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"status": "error", "error": "management handler unavailable"})
		return
	}
	// Check browser OAuth status via management handler; if completed, kick off a quick quota refresh.
	rec := &statusCaptureWriter{ResponseWriter: c.Writer, body: &bytes.Buffer{}}
	origWriter := c.Writer
	c.Writer = rec
	s.mgmt.GetAuthStatus(c)
	c.Writer = origWriter

	var mgmtResp map[string]any
	if json.Unmarshal(rec.body.Bytes(), &mgmtResp) == nil {
		if st, _ := mgmtResp["status"].(string); st == "ok" {
			go func() {
				time.Sleep(1 * time.Second)
				rctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
				defer cancel()
				_, _ = s.refreshAllCodexQuotas(rctx)
			}()
		}
	}
	c.Data(rec.statusCodeOr(http.StatusOK), "application/json; charset=utf-8", rec.body.Bytes())
}

type statusCaptureWriter struct {
	gin.ResponseWriter
	body   *bytes.Buffer
	status int
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	w.status = code
}

func (w *statusCaptureWriter) Write(b []byte) (int, error) {
	return w.body.Write(b)
}

func (w *statusCaptureWriter) WriteString(s string) (int, error) {
	return w.body.WriteString(s)
}

func (w *statusCaptureWriter) statusCodeOr(fallback int) int {
	if w.status > 0 {
		return w.status
	}
	return fallback
}

func (s *Server) handlePoolUpdateRouting(c *gin.Context) {
	if s.cfg == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "config unavailable"})
		return
	}
	var body struct {
		Strategy        *string `json:"strategy"`
		SessionAffinity *bool   `json:"session_affinity"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body"})
		return
	}

	if body.Strategy != nil {
		switch strings.ToLower(strings.TrimSpace(*body.Strategy)) {
		case "soonest-reset", "fill-first", "round-robin":
			s.cfg.Routing.Strategy = strings.ToLower(strings.TrimSpace(*body.Strategy))
		default:
			c.JSON(http.StatusBadRequest, gin.H{"error": "unsupported routing strategy"})
			return
		}
	}
	if body.SessionAffinity != nil {
		s.cfg.Routing.SessionAffinity = *body.SessionAffinity
	}

	if s.configFilePath != "" {
		if err := config.SaveConfigPreserveComments(s.configFilePath, s.cfg); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("failed to save config: %v", err)})
			return
		}
	}

	// Apply selector immediately in-process too so it takes effect without waiting for watcher debounce.
	if s.handlers != nil && s.handlers.AuthManager != nil {
		switch strings.ToLower(strings.TrimSpace(s.cfg.Routing.Strategy)) {
		case "fill-first":
			s.handlers.AuthManager.SetSelector(&coreauth.FillFirstSelector{})
		case "soonest-reset":
			s.handlers.AuthManager.SetSelector(coreauth.NewSoonestResetSelector(coreauth.DefaultQuotaResetTracker()))
		default:
			s.handlers.AuthManager.SetSelector(&coreauth.RoundRobinSelector{})
		}
	}

	c.JSON(http.StatusOK, gin.H{
		"status": "ok",
		"routing": map[string]any{
			"strategy":             s.cfg.Routing.Strategy,
			"session_affinity":     s.cfg.Routing.SessionAffinity,
			"session_affinity_ttl": s.cfg.Routing.SessionAffinityTTL,
		},
	})
}

func (s *Server) buildPoolOverview() poolOverviewDTO {
	now := time.Now()
	tracker := coreauth.DefaultQuotaResetTracker()

	var accounts []poolAccountDTO
	var codexRankCandidates []int

	if s.handlers != nil && s.handlers.AuthManager != nil {
		list := s.handlers.AuthManager.List()
		for _, item := range list {
			if item == nil {
				continue
			}
			auth := item
			if latest, ok := s.handlers.AuthManager.GetByID(item.ID); ok && latest != nil {
				auth = latest
			}

			name := strings.TrimSpace(auth.FileName)
			if name == "" {
				name = filepath.Base(strings.TrimSpace(auth.ID))
			}
			provider := strings.ToLower(strings.TrimSpace(auth.Provider))
			email := ""
			accountID := ""
			planType := ""
			subUntil := ""

			if auth.Metadata != nil {
				if v, _ := auth.Metadata["email"].(string); strings.TrimSpace(v) != "" {
					email = strings.TrimSpace(v)
				}
				if v, _ := auth.Metadata["account_id"].(string); strings.TrimSpace(v) != "" {
					accountID = strings.TrimSpace(v)
				}
				if idTok, _ := auth.Metadata["id_token"].(string); strings.TrimSpace(idTok) != "" {
					if claims, err := codex.ParseJWTToken(idTok); err == nil && claims != nil {
						if p := strings.TrimSpace(claims.CodexAuthInfo.ChatgptPlanType); p != "" {
							planType = strings.ToLower(p)
						}
						if u, ok := claims.CodexAuthInfo.ChatgptSubscriptionActiveUntil.(string); ok && strings.TrimSpace(u) != "" {
							subUntil = strings.TrimSpace(u)
						}
						if email == "" && strings.TrimSpace(claims.GetUserEmail()) != "" {
							email = strings.TrimSpace(claims.GetUserEmail())
						}
						if accountID == "" && strings.TrimSpace(claims.GetAccountID()) != "" {
							accountID = strings.TrimSpace(claims.GetAccountID())
						}
					}
				}
			}
			if email == "" {
				email = strings.TrimSpace(auth.Label)
			}
			if planType == "" && auth.Attributes != nil {
				planType = strings.ToLower(strings.TrimSpace(auth.Attributes["plan_type"]))
			}

			qDTO := poolQuotaDTO{}
			if qInfo, ok := tracker.Get(auth.ID); ok {
				qDTO.Known = true
				qDTO.PrimaryUsedPct = qInfo.PrimaryUsedPct
				qDTO.SecondaryUsedPct = qInfo.SecondaryUsedPct
				qDTO.LimitReached = qInfo.LimitReached
				if !qInfo.PrimaryResetAt.IsZero() {
					qDTO.PrimaryResetAt = qInfo.PrimaryResetAt.UTC().Format(time.RFC3339)
				}
				if !qInfo.SecondaryResetAt.IsZero() {
					qDTO.SecondaryResetAt = qInfo.SecondaryResetAt.UTC().Format(time.RFC3339)
				}
				if !qInfo.UpdatedAt.IsZero() {
					qDTO.UpdatedAt = qInfo.UpdatedAt.UTC().Format(time.RFC3339)
				}
			}

			status := "active"
			if auth.Disabled {
				status = "disabled"
			} else if qDTO.LimitReached {
				status = "limited"
			} else if auth.Unavailable || (!auth.NextRetryAfter.IsZero() && auth.NextRetryAfter.After(now)) {
				status = "cooling"
			} else if auth.Status == coreauth.StatusError {
				status = "error"
			}

			nextRetry := ""
			if !auth.NextRetryAfter.IsZero() && auth.NextRetryAfter.After(now) {
				nextRetry = auth.NextRetryAfter.UTC().Format(time.RFC3339)
			}

			dto := poolAccountDTO{
				ID:                auth.ID,
				Name:              name,
				Provider:          provider,
				Email:             email,
				AccountID:         accountID,
				PlanType:          planType,
				SubscriptionUntil: subUntil,
				Disabled:          auth.Disabled,
				Unavailable:       auth.Unavailable,
				Status:            status,
				StatusMessage:     strings.TrimSpace(auth.StatusMessage),
				NextRetryAfter:    nextRetry,
				Quota:             qDTO,
			}
			accounts = append(accounts, dto)
			if provider == "codex" && !auth.Disabled {
				codexRankCandidates = append(codexRankCandidates, len(accounts)-1)
			}
		}
	}

	// Rank enabled Codex accounts in exact soonest-reset order.
	sort.SliceStable(codexRankCandidates, func(i, j int) bool {
		a := accounts[codexRankCandidates[i]]
		b := accounts[codexRankCandidates[j]]
		aInfo, _ := tracker.Get(a.ID)
		bInfo, _ := tracker.Get(b.ID)
		return poolSoonestBetter(a.ID, aInfo, b.ID, bInfo, now)
	})
	for idx, accIdx := range codexRankCandidates {
		accounts[accIdx].BurnRank = idx + 1
	}

	// Sort overall list: Codex enabled (by burn rank), Codex disabled, other providers.
	sort.SliceStable(accounts, func(i, j int) bool {
		a, b := accounts[i], accounts[j]
		aCodex := a.Provider == "codex"
		bCodex := b.Provider == "codex"
		if aCodex != bCodex {
			return aCodex
		}
		if a.Disabled != b.Disabled {
			return !a.Disabled
		}
		if a.BurnRank > 0 && b.BurnRank > 0 {
			return a.BurnRank < b.BurnRank
		}
		return a.Email < b.Email
	})

	codexTotal := 0
	codexEnabled := 0
	codexActivePlus := 0
	codexLimited := 0
	otherTotal := 0
	sum5h := 0
	count5h := 0
	sum7d := 0
	count7d := 0
	activeBurnEmail := ""
	latestQuotaUpdate := time.Time{}

	for _, acc := range accounts {
		if acc.Provider != "codex" {
			otherTotal++
			continue
		}
		codexTotal++
		if !acc.Disabled {
			codexEnabled++
			if acc.BurnRank == 1 && !acc.Quota.LimitReached {
				activeBurnEmail = acc.Email
			}
		}
		if acc.PlanType == "plus" || acc.PlanType == "pro" || acc.PlanType == "team" {
			codexActivePlus++
		}
		if acc.Quota.LimitReached && !acc.Disabled {
			codexLimited++
		}
		if acc.Quota.Known && !acc.Disabled {
			if acc.Quota.PrimaryResetAt != "" {
				sum5h += acc.Quota.PrimaryUsedPct
				count5h++
			}
			if acc.Quota.SecondaryResetAt != "" {
				sum7d += acc.Quota.SecondaryUsedPct
				count7d++
			}
			if ts, err := time.Parse(time.RFC3339, acc.Quota.UpdatedAt); err == nil && ts.After(latestQuotaUpdate) {
				latestQuotaUpdate = ts
			}
		}
	}

	avg5h := 0
	if count5h > 0 {
		avg5h = sum5h / count5h
	}
	avg7d := 0
	if count7d > 0 {
		avg7d = sum7d / count7d
	}

	strategy := "soonest-reset"
	sessionAffinity := false
	sessionAffinityTTL := ""
	host := "127.0.0.1"
	port := 8317
	if s.cfg != nil {
		if st := strings.TrimSpace(s.cfg.Routing.Strategy); st != "" {
			strategy = st
		}
		sessionAffinity = s.cfg.Routing.SessionAffinity
		sessionAffinityTTL = s.cfg.Routing.SessionAffinityTTL
		if strings.TrimSpace(s.cfg.Host) != "" {
			host = s.cfg.Host
		}
		if s.cfg.Port > 0 {
			port = s.cfg.Port
		}
	}

	lastSyncStr := ""
	if !latestQuotaUpdate.IsZero() {
		lastSyncStr = latestQuotaUpdate.UTC().Format(time.RFC3339)
	}

	return poolOverviewDTO{
		Now:           now.UTC().Format(time.RFC3339),
		UptimeSeconds: int64(time.Since(poolServerStartedAt).Seconds()),
		Proxy: map[string]any{
			"host": host,
			"port": port,
		},
		Routing: map[string]any{
			"strategy":             strategy,
			"session_affinity":     sessionAffinity,
			"session_affinity_ttl": sessionAffinityTTL,
		},
		Summary: map[string]any{
			"codex_total":       codexTotal,
			"codex_enabled":     codexEnabled,
			"codex_active_plus": codexActivePlus,
			"codex_limited":     codexLimited,
			"other_total":       otherTotal,
			"avg_5h_used":       avg5h,
			"avg_7d_used":       avg7d,
			"active_burn_email": activeBurnEmail,
			"last_quota_sync":   lastSyncStr,
		},
		Accounts:       accounts,
		RecentActivity: s.readRecentPoolActivity(30),
	}
}

func poolSoonestBetter(candID string, cand coreauth.QuotaResetInfo, bestID string, best coreauth.QuotaResetInfo, now time.Time) bool {
	if cand.LimitReached != best.LimitReached {
		return !cand.LimitReached
	}
	candSec := cand.SecondaryResetAt.After(now)
	bestSec := best.SecondaryResetAt.After(now)
	if candSec != bestSec {
		return candSec
	}
	if candSec && !cand.SecondaryResetAt.Equal(best.SecondaryResetAt) {
		return cand.SecondaryResetAt.Before(best.SecondaryResetAt)
	}
	candPri := cand.PrimaryResetAt.After(now)
	bestPri := best.PrimaryResetAt.After(now)
	if candPri != bestPri {
		return candPri
	}
	if candPri && !cand.PrimaryResetAt.Equal(best.PrimaryResetAt) {
		return cand.PrimaryResetAt.Before(best.PrimaryResetAt)
	}
	return candID < bestID
}

func (s *Server) refreshAllCodexQuotas(ctx context.Context) (int, int) {
	if s.handlers == nil || s.handlers.AuthManager == nil || s.cfg == nil {
		return 0, 0
	}
	auths := s.handlers.AuthManager.List()
	var targets []*coreauth.Auth
	for _, item := range auths {
		if item == nil || item.ID == "" {
			continue
		}
		auth, ok := s.handlers.AuthManager.GetByID(item.ID)
		if !ok || auth == nil {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(auth.Provider), "codex") {
			continue
		}
		if auth.Attributes != nil && strings.TrimSpace(auth.Attributes["api_key"]) != "" {
			continue
		}
		if auth.Metadata == nil {
			continue
		}
		if token, _ := auth.Metadata["access_token"].(string); strings.TrimSpace(token) == "" {
			continue
		}
		targets = append(targets, auth)
	}
	if len(targets) == 0 {
		return 0, 0
	}

	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		refreshed int
		failed    int
	)
	for _, target := range targets {
		auth := target
		wg.Add(1)
		go func() {
			defer wg.Done()
			info, err := poolFetchCodexQuota(ctx, s.cfg, auth)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failed++
				log.Debugf("pool dashboard quota refresh failed for %s: %v", auth.ID, err)
				return
			}
			coreauth.DefaultQuotaResetTracker().Set(auth.ID, info)
			refreshed++
		}()
	}
	wg.Wait()
	return refreshed, failed
}

func poolFetchCodexQuota(ctx context.Context, cfg *config.Config, auth *coreauth.Auth) (coreauth.QuotaResetInfo, error) {
	reqCtx, cancel := context.WithTimeout(ctx, poolQuotaTimeout)
	defer cancel()

	token, _ := auth.Metadata["access_token"].(string)
	token = strings.TrimSpace(token)
	if token == "" {
		return coreauth.QuotaResetInfo{}, fmt.Errorf("missing access_token")
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, poolWhamUsageURL, nil)
	if err != nil {
		return coreauth.QuotaResetInfo{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", poolQuotaUserAgent)
	if acctID, _ := auth.Metadata["account_id"].(string); strings.TrimSpace(acctID) != "" {
		req.Header.Set("Chatgpt-Account-Id", strings.TrimSpace(acctID))
	}

	httpClient := helps.NewUtlsHTTPClient(reqCtx, cfg, auth, poolQuotaTimeout)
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

	var parsed struct {
		RateLimit struct {
			Allowed       bool `json:"allowed"`
			LimitReached  bool `json:"limit_reached"`
			PrimaryWindow *struct {
				UsedPercent       int   `json:"used_percent"`
				ResetAfterSeconds int64 `json:"reset_after_seconds"`
				ResetAt           int64 `json:"reset_at"`
			} `json:"primary_window"`
			SecondaryWindow *struct {
				UsedPercent       int   `json:"used_percent"`
				ResetAfterSeconds int64 `json:"reset_after_seconds"`
				ResetAt           int64 `json:"reset_at"`
			} `json:"secondary_window"`
		} `json:"rate_limit"`
	}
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

func parsePoolDeviceInterval(raw json.RawMessage) time.Duration {
	if len(raw) == 0 {
		return poolDeviceDefaultPollInterval
	}
	var asStr string
	if err := json.Unmarshal(raw, &asStr); err == nil {
		if sec, errConv := strconv.Atoi(strings.TrimSpace(asStr)); errConv == nil && sec > 0 {
			return time.Duration(sec) * time.Second
		}
	}
	var asInt int
	if err := json.Unmarshal(raw, &asInt); err == nil && asInt > 0 {
		return time.Duration(asInt) * time.Second
	}
	return poolDeviceDefaultPollInterval
}

func (s *Server) readRecentPoolActivity(limit int) []poolActivityDTO {
	if limit <= 0 {
		limit = 25
	}
	baseDir := s.currentPath
	if baseDir == "" && s.configFilePath != "" {
		baseDir = filepath.Dir(s.configFilePath)
	}
	logPath := filepath.Join(baseDir, "logs", "main.log")
	f, err := os.Open(logPath)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()

	stat, err := f.Stat()
	if err != nil {
		return nil
	}
	const tailBytes int64 = 128 * 1024
	if stat.Size() > tailBytes {
		_, _ = f.Seek(stat.Size()-tailBytes, io.SeekStart)
	}

	var matched []poolActivityDTO
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for scanner.Scan() {
		line := scanner.Text()
		m := poolLogLineRe.FindStringSubmatch(line)
		if len(m) != 6 {
			continue
		}
		ts, msg := m[1], m[5]
		switch {
		case strings.HasPrefix(msg, "soonest-reset: selected "):
			matched = append(matched, poolActivityDTO{
				Time:    ts,
				Kind:    "route",
				Account: extractLogField(msg, "auth="),
				Model:   extractLogField(msg, "model="),
				Detail:  "Selected via soonest-reset",
			})
		case strings.HasPrefix(msg, "session-affinity: cache "):
			kind := "affinity"
			detail := "Session affinity hit"
			if strings.Contains(msg, "cache miss") {
				detail = "New session binding"
			}
			matched = append(matched, poolActivityDTO{
				Time:    ts,
				Kind:    kind,
				Account: extractLogField(msg, "auth="),
				Model:   extractLogField(msg, "model="),
				Detail:  detail,
			})
		case strings.Contains(msg, "Codex quota reset refresh completed"):
			matched = append(matched, poolActivityDTO{
				Time:   ts,
				Kind:   "quota",
				Detail: msg,
			})
		case strings.HasPrefix(msg, "auth file changed"):
			matched = append(matched, poolActivityDTO{
				Time:   ts,
				Kind:   "auth",
				Detail: msg,
			})
		}
	}

	if len(matched) > limit {
		matched = matched[len(matched)-limit:]
	}
	// Reverse newest first
	for i, j := 0, len(matched)-1; i < j; i, j = i+1, j-1 {
		matched[i], matched[j] = matched[j], matched[i]
	}
	return matched
}

func extractLogField(msg, prefix string) string {
	idx := strings.Index(msg, prefix)
	if idx < 0 {
		return ""
	}
	rest := msg[idx+len(prefix):]
	if sp := strings.IndexAny(rest, " \t|"); sp >= 0 {
		rest = rest[:sp]
	}
	return strings.TrimSpace(rest)
}
