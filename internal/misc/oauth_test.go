package misc

import "testing"

func TestParseOAuthCallbackPastedCodeAndState(t *testing.T) {
	callback, errParse := ParseOAuthCallback("auth-code#native-state")
	if errParse != nil {
		t.Fatalf("ParseOAuthCallback() error = %v", errParse)
	}
	if callback.Code != "auth-code" || callback.State != "native-state" {
		t.Fatalf("callback = %+v, want code auth-code and state native-state", callback)
	}
}

func TestEncodeQueryPairsUsesNativeEscapingAndOrder(t *testing.T) {
	got := EncodeQueryPairs(
		OAuthPair{Key: "scope", Value: "openid profile"},
		OAuthPair{Key: "redirect_uri", Value: "http://127.0.0.1/callback"},
	)
	want := "scope=openid%20profile&redirect_uri=http%3A%2F%2F127.0.0.1%2Fcallback"
	if got != want {
		t.Fatalf("EncodeQueryPairs() = %q, want %q", got, want)
	}
}
