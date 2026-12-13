package managementasset

import (
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v7/internal/config"
)

func TestAutoUpdateSkipReason(t *testing.T) {
	tests := []struct {
		name       string
		cfg        *config.Config
		wantReason string
		wantSkip   bool
	}{
		{
			name:       "nil config",
			cfg:        nil,
			wantReason: "config not yet available",
			wantSkip:   true,
		},
		{
			name: "cluster mode",
			cfg: &config.Config{
				Home: config.HomeConfig{Enabled: true},
			},
			wantReason: "cluster mode enabled",
			wantSkip:   true,
		},
		{
			name: "control panel disabled",
			cfg: &config.Config{
				RemoteManagement: config.RemoteManagement{DisableControlPanel: true},
			},
			wantReason: "control panel disabled",
			wantSkip:   true,
		},
		{
			name: "auto update disabled",
			cfg: &config.Config{
				RemoteManagement: config.RemoteManagement{DisableAutoUpdatePanel: true},
			},
			wantReason: "disable-auto-update-panel is enabled",
			wantSkip:   true,
		},
		{
			name:       "enabled",
			cfg:        &config.Config{},
			wantReason: "",
			wantSkip:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotReason, gotSkip := autoUpdateSkipReason(tt.cfg)
			if gotReason != tt.wantReason || gotSkip != tt.wantSkip {
				t.Fatalf("autoUpdateSkipReason() = (%q, %t), want (%q, %t)", gotReason, gotSkip, tt.wantReason, tt.wantSkip)
			}
		})
	}
}

func TestResolveReleaseURL(t *testing.T) {
	tests := []struct {
		repo string
		want string
	}{
		{"", defaultManagementReleaseURL},
		{config.DefaultPanelGitHubRepository, defaultManagementReleaseURL},
		{"https://github.com/router-for-me/Cli-Proxy-API-Management-Center.git/", defaultManagementReleaseURL},
		{"https://api.github.com/repos/router-for-me/Cli-Proxy-API-Management-Center/releases/latest", defaultManagementReleaseURL},
		{defaultManagementReleaseURL, defaultManagementReleaseURL},
		{"https://github.com/example/custom-panel", "https://api.github.com/repos/example/custom-panel/releases/latest"},
		{"https://api.github.com/repos/example/custom-panel/releases/latest", "https://api.github.com/repos/example/custom-panel/releases/latest"},
		{"https://api.github.com/repos/example/custom-panel/releases/tags/v1.0.0", "https://api.github.com/repos/example/custom-panel/releases/tags/v1.0.0"},
	}
	for _, tt := range tests {
		t.Run(tt.repo, func(t *testing.T) {
			if got := resolveReleaseURL(tt.repo); got != tt.want {
				t.Fatalf("resolveReleaseURL(%q) = %q, want %q", tt.repo, got, tt.want)
			}
		})
	}
}
