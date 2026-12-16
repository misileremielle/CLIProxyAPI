package xai

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"runtime"
	"strings"

	"github.com/MoeForge/moego/base64"
)

// PKCECodes holds a PKCE verifier and its S256 challenge.
type PKCECodes struct {
	CodeVerifier  string
	CodeChallenge string
}

// GeneratePKCECodes generates the 32-byte verifier used by the native Grok CLI.
func GeneratePKCECodes() (*PKCECodes, error) {
	buf := make([]byte, 32)
	if _, errRead := rand.Read(buf); errRead != nil {
		return nil, fmt.Errorf("failed to generate random bytes: %w", errRead)
	}
	verifier := base64.RawURLEncoding.EncodeToString(buf)
	challengeBytes := sha256.Sum256([]byte(verifier))
	return &PKCECodes{
		CodeVerifier:  verifier,
		CodeChallenge: base64.RawURLEncoding.EncodeToString(challengeBytes[:]),
	}, nil
}

// clientUserAgent reproduces the native Grok CLI platform user agent.
func clientUserAgent() string {
	osName := runtime.GOOS
	if osName == "darwin" {
		osName = "macos"
	}
	arch := runtime.GOARCH
	switch arch {
	case "amd64":
		arch = "x86_64"
	case "arm64":
		arch = "aarch64"
	}
	return "grok-shell/" + ClientVersion + " (" + strings.ToLower(osName) + "; " + arch + ")"
}
