package executor

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func TestApplyClaudeHeadersSynthesizesFirstPartyRequestClass(t *testing.T) {
	auth := &cliproxyauth.Auth{ID: "request-class", Metadata: map[string]any{"access_token": "sk-ant-oat01-request-class"}}
	body := []byte(`{"model":"claude-opus-5","messages":[{"role":"user","content":"hi"}]}`)

	tests := []struct {
		name      string
		target    string
		incoming  string
		confirmed bool
		want      string
	}{
		{name: "official first party", target: "https://api.anthropic.com/v1/messages?beta=true", want: "main"},
		{name: "custom gateway", target: "https://gateway.example/v1/messages?beta=true", want: ""},
		{
			name:     "official first party ignores unconfirmed caller class",
			target:   "https://api.anthropic.com/v1/messages?beta=true",
			incoming: "custom",
			want:     "main",
		},
		{
			name:      "custom gateway preserves confirmed caller class",
			target:    "https://gateway.example/v1/messages?beta=true",
			incoming:  "custom",
			confirmed: true,
			want:      "custom",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.target, strings.NewReader("{}"))
			req.Header = http.Header{}
			incoming := http.Header{}
			if tc.incoming != "" {
				incoming.Set("X-Claude-1p-Request-Class", tc.incoming)
			}
			if errApply := applyClaudeHeaders(req, auth, "sk-ant-oat01-request-class", false, nil, body, nil, incoming, tc.confirmed); errApply != nil {
				t.Fatalf("applyClaudeHeaders: %v", errApply)
			}
			if got := req.Header.Get("X-Claude-1p-Request-Class"); got != tc.want {
				t.Fatalf("X-Claude-1p-Request-Class = %q, want %q", got, tc.want)
			}
		})
	}
}
