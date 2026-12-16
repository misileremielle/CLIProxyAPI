package kimi

import (
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/google/uuid"
	log "github.com/sirupsen/logrus"
)

const (
	// KimiCLIVersion is the current native Kimi Code CLI version.
	KimiCLIVersion = "1.52.0"
	// KimiCLIPlatform is the native platform identifier.
	KimiCLIPlatform = "kimi_cli"
	// KimiCLIUserAgent is the native Kimi Code CLI user agent.
	KimiCLIUserAgent = "KimiCLI/" + KimiCLIVersion
)

var kimiDeviceIDMu sync.Mutex

func kimiShareDir() string {
	if shareDir := strings.TrimSpace(os.Getenv("KIMI_SHARE_DIR")); shareDir != "" {
		return shareDir
	}
	homeDir, errHome := os.UserHomeDir()
	if errHome != nil || strings.TrimSpace(homeDir) == "" {
		return ""
	}
	return filepath.Join(homeDir, ".kimi")
}

// GetOrCreateDeviceID returns the persisted native Kimi Code CLI device ID.
func GetOrCreateDeviceID() string {
	kimiDeviceIDMu.Lock()
	defer kimiDeviceIDMu.Unlock()

	shareDir := kimiShareDir()
	if shareDir != "" {
		deviceIDPath := filepath.Join(shareDir, "device_id")
		if data, errRead := os.ReadFile(deviceIDPath); errRead == nil {
			if deviceID := strings.TrimSpace(string(data)); deviceID != "" {
				return deviceID
			}
		}
		deviceID := strings.ReplaceAll(uuid.NewString(), "-", "")
		if errMkdir := os.MkdirAll(shareDir, 0o700); errMkdir == nil {
			if errWrite := os.WriteFile(deviceIDPath, []byte(deviceID), 0o600); errWrite != nil {
				log.Warnf("kimi: failed to persist device id: %v", errWrite)
			}
		}
		return deviceID
	}
	return strings.ReplaceAll(uuid.NewString(), "-", "")
}

// DeviceName returns the native machine hostname header value.
func DeviceName() string {
	hostname, errHostname := os.Hostname()
	if errHostname != nil {
		return "unknown"
	}
	return hostname
}

// CommonHeaders returns the native Kimi Code CLI request headers.
func CommonHeaders(deviceID string) map[string]string {
	deviceID = strings.TrimSpace(deviceID)
	if deviceID == "" {
		deviceID = GetOrCreateDeviceID()
	}
	return map[string]string{
		"User-Agent":         asciiHeaderValue(KimiCLIUserAgent),
		"X-Msh-Platform":     KimiCLIPlatform,
		"X-Msh-Version":      KimiCLIVersion,
		"X-Msh-Device-Name":  asciiHeaderValue(DeviceName()),
		"X-Msh-Device-Model": asciiHeaderValue(DeviceModel()),
		"X-Msh-Os-Version":   asciiHeaderValue(OSVersion()),
		"X-Msh-Device-Id":    asciiHeaderValue(deviceID),
	}
}

func asciiHeaderValue(value string) string {
	var builder strings.Builder
	for _, r := range strings.TrimSpace(value) {
		if r >= 0x20 && r <= 0x7e {
			builder.WriteRune(r)
		}
	}
	trimmed := strings.TrimSpace(builder.String())
	if trimmed == "" {
		return "unknown"
	}
	return trimmed
}
