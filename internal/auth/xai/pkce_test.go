package xai

import (
	"testing"

	"github.com/MoeForge/moego/base64"
)

func TestGeneratePKCECodesMatchesNativeGrokCLI(t *testing.T) {
	pkce, errGenerate := GeneratePKCECodes()
	if errGenerate != nil {
		t.Fatalf("GeneratePKCECodes() error = %v", errGenerate)
	}
	if len(pkce.CodeVerifier) != 43 {
		t.Fatalf("code verifier length = %d, want 43", len(pkce.CodeVerifier))
	}
	decoded, errDecode := base64.RawURLEncoding.DecodeString(pkce.CodeVerifier)
	if errDecode != nil || len(decoded) != 32 {
		t.Fatalf("verifier decoded length = %d, error = %v, want 32 bytes", len(decoded), errDecode)
	}
}
