package cmd

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v7/internal/config"
	sdkAuth "github.com/router-for-me/CLIProxyAPI/v7/sdk/auth"
)

// DoKiroLogin saves a Kiro account using device login, an API key, or local import.
func DoKiroLogin(cfg *config.Config, options *LoginOptions, importLocal bool) {
	if options == nil {
		options = &LoginOptions{}
	}
	metadata := make(map[string]string)
	if importLocal {
		metadata["auto_import"] = "true"
	} else if key := strings.TrimSpace(os.Getenv("KIRO_API_KEY")); key != "" {
		metadata["api_key"] = key
	}
	manager := newAuthManager()
	_, savedPath, err := manager.Login(context.Background(), "kiro", cfg, &sdkAuth.LoginOptions{
		NoBrowser: options.NoBrowser, CallbackPort: options.CallbackPort,
		Metadata: metadata, Prompt: options.Prompt,
	})
	if err != nil {
		fmt.Printf("Kiro authentication failed: %v\n", err)
		return
	}
	if savedPath != "" {
		fmt.Printf("Authentication saved to %s\n", savedPath)
	}
	fmt.Println("Kiro authentication successful!")
}
