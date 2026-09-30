package kiro

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type localImportTransport func(*http.Request) (*http.Response, error)

func (f localImportTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestImportLocalCredentialsPreservesCachedProfile(t *testing.T) {
	localHome := t.TempDir()
	t.Setenv("HOME", localHome)
	t.Setenv("USERPROFILE", localHome)
	cache := filepath.Join(localHome, ".aws", "sso", "cache")
	if err := os.MkdirAll(cache, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cache, "kiro-auth-token.json"), []byte(`{"refreshToken":"aorAAAAAG-test","profileArn":"cached-profile","authMethod":"social"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	requests := 0
	svc := NewKiroAuth(nil, &http.Client{Transport: localImportTransport(func(req *http.Request) (*http.Response, error) {
		requests++
		if req.URL.String() != KiroAuthService+"/refreshToken" {
			t.Errorf("unexpected credential request: %s", req.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"accessToken":"fresh-access","refreshToken":"fresh-refresh","expiresIn":3600}`))}, nil
	})})
	creds, err := svc.ImportLocalCredentials(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if creds.ProfileArn != "cached-profile" || creds.AccessToken != "fresh-access" || creds.RefreshToken != "fresh-refresh" {
		t.Fatal("import must preserve the cached profile and use refreshed credentials")
	}
	if requests != 1 || creds.ExpiresAt == 0 || creds.Region != DefaultAwsRegion || creds.AuthMethod != "social" {
		t.Fatal("import must return a complete credential without another profile lookup")
	}
}
