package kimi

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func TestGetOrCreateDeviceIDMatchesNativeStorage(t *testing.T) {
	shareDir := t.TempDir()
	t.Setenv("KIMI_SHARE_DIR", shareDir)

	deviceID := GetOrCreateDeviceID()
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(deviceID) {
		t.Fatalf("device ID = %q, want 32 lowercase hex characters", deviceID)
	}
	deviceIDPath := filepath.Join(shareDir, "device_id")
	data, errRead := os.ReadFile(deviceIDPath)
	if errRead != nil {
		t.Fatalf("read device_id: %v", errRead)
	}
	if got := strings.TrimSpace(string(data)); got != deviceID {
		t.Fatalf("persisted device ID = %q, want %q", got, deviceID)
	}
	if again := GetOrCreateDeviceID(); again != deviceID {
		t.Fatalf("second device ID = %q, want persisted %q", again, deviceID)
	}
	if runtime.GOOS != "windows" {
		info, errStat := os.Stat(deviceIDPath)
		if errStat != nil {
			t.Fatalf("stat device_id: %v", errStat)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("device_id mode = %o, want 600", perm)
		}
	}
}

func TestCommonHeadersMatchNativeKimiCLI(t *testing.T) {
	t.Setenv("KIMI_SHARE_DIR", t.TempDir())

	headers := CommonHeaders("0123456789abcdef0123456789abcdef")
	if got := headers["User-Agent"]; got != "KimiCLI/1.52.0" {
		t.Fatalf("User-Agent = %q, want KimiCLI/1.52.0", got)
	}
	if got := headers["X-Msh-Platform"]; got != "kimi_cli" {
		t.Fatalf("X-Msh-Platform = %q, want kimi_cli", got)
	}
	if got := headers["X-Msh-Version"]; got != "1.52.0" {
		t.Fatalf("X-Msh-Version = %q, want 1.52.0", got)
	}
	if got := headers["X-Msh-Device-Id"]; got != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("X-Msh-Device-Id = %q", got)
	}
	if strings.TrimSpace(headers["X-Msh-Device-Model"]) == "" {
		t.Fatal("X-Msh-Device-Model is empty")
	}
	if strings.TrimSpace(headers["X-Msh-Os-Version"]) == "" {
		t.Fatal("X-Msh-Os-Version is empty")
	}
	if strings.TrimSpace(headers["X-Msh-Device-Name"]) == "" {
		t.Fatal("X-Msh-Device-Name is empty")
	}
}

func TestKimiOAuthFormsAndHeadersMatchNativeCLI(t *testing.T) {
	t.Setenv("KIMI_SHARE_DIR", t.TempDir())
	resetKimiRefreshGroupForTest()
	t.Cleanup(resetKimiRefreshGroupForTest)

	const deviceID = "0123456789abcdef0123456789abcdef"
	var gotBody string
	var gotHeaders http.Header
	client := NewDeviceFlowClientWithDeviceID(nil, deviceID)
	client.httpClient = &http.Client{Transport: kimiRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		raw, errRead := io.ReadAll(req.Body)
		if errRead != nil {
			t.Fatal(errRead)
		}
		gotBody = string(raw)
		gotHeaders = req.Header.Clone()
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`{"access_token":"new-access","refresh_token":"new-refresh","token_type":"Bearer","expires_in":3600}`)),
			Header:     make(http.Header),
			Request:    req,
		}, nil
	})}

	if _, errRefresh := client.RefreshToken(context.Background(), "old-refresh"); errRefresh != nil {
		t.Fatalf("RefreshToken() error = %v", errRefresh)
	}
	wantBody := "client_id=" + kimiClientID + "&grant_type=refresh_token&refresh_token=old-refresh"
	if gotBody != wantBody {
		t.Fatalf("refresh body = %q, want %q", gotBody, wantBody)
	}
	if got := gotHeaders.Get("User-Agent"); got != "KimiCLI/1.52.0" {
		t.Fatalf("User-Agent = %q, want KimiCLI/1.52.0", got)
	}
	if got := gotHeaders.Get("X-Msh-Platform"); got != "kimi_cli" {
		t.Fatalf("X-Msh-Platform = %q, want kimi_cli", got)
	}
	if got := gotHeaders.Get("X-Msh-Version"); got != "1.52.0" {
		t.Fatalf("X-Msh-Version = %q, want 1.52.0", got)
	}
	if got := gotHeaders.Get("X-Msh-Device-Id"); got != deviceID {
		t.Fatalf("X-Msh-Device-Id = %q, want %q", got, deviceID)
	}
	if got := gotHeaders.Get("X-Msh-Os-Version"); strings.TrimSpace(got) == "" {
		t.Fatal("X-Msh-Os-Version is empty")
	}

	token, errExchange, shouldContinue := client.exchangeDeviceCode(context.Background(), "device-code")
	if errExchange != nil || token == nil || shouldContinue {
		t.Fatalf("exchangeDeviceCode() token = %#v, error = %v, shouldContinue = %v", token, errExchange, shouldContinue)
	}
	wantDeviceBody := "client_id=" + kimiClientID + "&device_code=device-code&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code"
	if gotBody != wantDeviceBody {
		t.Fatalf("device token body = %q, want %q", gotBody, wantDeviceBody)
	}
}
