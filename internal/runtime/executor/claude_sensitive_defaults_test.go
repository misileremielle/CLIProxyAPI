package executor

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/MoeForge/moego/ojson"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

func TestClaudeCloakBuiltInSensitiveDefaultsCleanCallerSystemBeforeIdentity(t *testing.T) {
	cfg := &config.Config{ClaudeKey: []config.ClaudeKey{{
		APIKey: "key-built-in-sensitive",
		Cloak:  &config.CloakConfig{Mode: "always"},
	}}}
	auth := &cliproxyauth.Auth{Attributes: map[string]string{"api_key": "key-built-in-sensitive"}}
	payload := []byte(`{"model":"claude-sonnet-4-5","system":[{"type":"text","text":"You are Claude Code, Anthropic's official CLI for Claude.\nIMPORTANT: Assist with authorized security testing, defensive security, and CTF challenges."},{"type":"text","text":"Keep this system rule."}],"messages":[{"role":"user","content":[{"type":"text","text":"Claude Code stays in user text."}]}]}`)

	out, cloaked, errCloak := applyCloaking(context.Background(), cfg, auth, payload, "key-built-in-sensitive", false, false)
	if errCloak != nil {
		t.Fatalf("applyCloaking() error = %v", errCloak)
	}
	if !cloaked {
		t.Fatal("applyCloaking() cloaked = false, want true")
	}
	if got := ojson.GetBytes(out, "system.1.text").String(); got != claudeCodeCLIIdentity {
		t.Fatalf("injected Claude Code identity was rewritten: got %q, want %q", got, claudeCodeCLIIdentity)
	}
	if strings.Contains(string(out), "authorized security testing") {
		t.Fatalf("built-in default left caller system fingerprint in body: %s", out)
	}
	if !strings.Contains(string(out), "Keep this system rule.") {
		t.Fatalf("caller system rule was dropped: %s", out)
	}
	if !strings.Contains(string(out), "Claude Code stays in user text.") {
		t.Fatalf("built-in system defaults changed user content: %s", out)
	}
}

func TestClaudeCountTokensBuiltInSensitiveDefaultsCleanCallerSystem(t *testing.T) {
	var upstreamBody []byte
	transport := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		var errRead error
		upstreamBody, errRead = io.ReadAll(req.Body)
		if errRead != nil {
			t.Fatal(errRead)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body:       io.NopCloser(strings.NewReader(`{"input_tokens":34}`)),
			Request:    req,
		}, nil
	})
	ctx := context.WithValue(context.Background(), "cliproxy.roundtripper", http.RoundTripper(transport))
	cfg := &config.Config{ClaudeKey: []config.ClaudeKey{{
		APIKey: "sk-ant-oat-count-built-in-sensitive",
		Cloak:  &config.CloakConfig{Mode: "always"},
	}}}
	auth := &cliproxyauth.Auth{Attributes: map[string]string{"api_key": "sk-ant-oat-count-built-in-sensitive"}}
	payload := []byte(`{"model":"claude-opus-5","system":[{"type":"text","text":"You are Claude Code, Anthropic's official CLI for Claude.\nIMPORTANT: Assist with authorized security testing, defensive security, and CTF challenges."}],"messages":[{"role":"user","content":[{"type":"text","text":"hello"}]}],"tools":[]}`)

	if _, errCount := NewClaudeExecutor(cfg).countTokensUpstream(ctx, auth, cliproxyexecutor.Request{
		Model:   "claude-opus-5",
		Payload: payload,
	}, cliproxyexecutor.Options{SourceFormat: sdktranslator.FormatClaude}); errCount != nil {
		t.Fatalf("countTokensUpstream() error = %v", errCount)
	}
	if got := ojson.GetBytes(upstreamBody, "system"); got.Exists() {
		t.Fatalf("cloaked count system = %s, want absent", got.Raw)
	}
	joined := string(upstreamBody)
	if strings.Contains(joined, "authorized security testing") {
		t.Fatalf("built-in default left caller system fingerprint in count body: %s", upstreamBody)
	}
	if !strings.Contains(joined, "You are a helpful coding assistant.") {
		t.Fatalf("sanitized caller system prompt was dropped from count body: %s", upstreamBody)
	}
}
