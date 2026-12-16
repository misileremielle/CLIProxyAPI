//go:build windows

package kimi

import (
	"fmt"
	"runtime"
	"strconv"

	"golang.org/x/sys/windows"
)

func windowsMachine() string {
	switch runtime.GOARCH {
	case "amd64":
		return "AMD64"
	case "arm64":
		return "ARM64"
	case "386":
		return "x86"
	default:
		return runtime.GOARCH
	}
}

// DeviceModel returns the native platform device model header value.
func DeviceModel() string {
	version := windows.RtlGetVersion()
	release := strconv.Itoa(int(version.MajorVersion))
	if release == "10" && version.BuildNumber >= 22000 {
		release = "11"
	}
	if release != "" && runtime.GOARCH != "" {
		return fmt.Sprintf("Windows %s %s", release, windowsMachine())
	}
	return "Windows " + release
}

// OSVersion returns the native platform version header value.
func OSVersion() string {
	version := windows.RtlGetVersion()
	return fmt.Sprintf("%d.%d.%d", version.MajorVersion, version.MinorVersion, version.BuildNumber)
}
