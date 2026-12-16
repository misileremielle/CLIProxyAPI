package auth

import "testing"

func TestXAIAuthenticatorProviderAndRefreshLead(t *testing.T) {
	authenticator := NewXAIAuthenticator()
	if authenticator.Provider() != "xai" {
		t.Fatalf("Provider() = %q, want xai", authenticator.Provider())
	}
	lead := authenticator.RefreshLead()
	if lead == nil || *lead <= 0 {
		t.Fatalf("RefreshLead() = %v, want positive duration", lead)
	}
}

func TestBuildXAIAuthorizationURLMatchesNativeGrokCLI(t *testing.T) {
	got, errBuild := BuildXAIAuthorizationURL(
		"https://auth.x.ai/oauth2/authorize",
		"http://127.0.0.1:56121/callback",
		"challenge",
		"state",
		"nonce",
	)
	if errBuild != nil {
		t.Fatalf("BuildXAIAuthorizationURL() error = %v", errBuild)
	}
	want := "https://auth.x.ai/oauth2/authorize?response_type=code&client_id=b1a00492-073a-47ea-816f-4c329264a828" +
		"&redirect_uri=http%3A%2F%2F127.0.0.1%3A56121%2Fcallback" +
		"&scope=openid%20profile%20email%20offline_access%20grok-cli%3Aaccess%20api%3Aaccess%20conversations%3Aread%20conversations%3Awrite%20workspaces%3Aread%20workspaces%3Awrite" +
		"&code_challenge=challenge&code_challenge_method=S256&state=state&nonce=nonce&referrer=grok-build"
	if got != want {
		t.Fatalf("authorization URL = %q, want %q", got, want)
	}
}
