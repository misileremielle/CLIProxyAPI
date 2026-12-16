//go:build !windows

package kimi

import (
	"fmt"
	"os"
	"regexp"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
)

var darwinProductVersionPattern = regexp.MustCompile(`<key>\s*ProductVersion\s*</key>\s*<string>([^<]+)</string>`)

func unameString(field []byte) string {
	buf := make([]byte, 0, len(field))
	for _, value := range field {
		if value == 0 {
			break
		}
		buf = append(buf, byte(value))
	}
	return strings.TrimSpace(string(buf))
}

func unameFields() (system, release, version, machine string) {
	var uts unix.Utsname
	if errUname := unix.Uname(&uts); errUname != nil {
		return runtime.GOOS, "", "", runtime.GOARCH
	}
	return unameString(uts.Sysname[:]), unameString(uts.Release[:]), unameString(uts.Version[:]), unameString(uts.Machine[:])
}

func platformSystemName(sysname string) string {
	switch strings.ToLower(strings.TrimSpace(sysname)) {
	case "darwin":
		return "macOS"
	case "linux":
		return "Linux"
	case "freebsd":
		return "FreeBSD"
	case "openbsd":
		return "OpenBSD"
	case "netbsd":
		return "NetBSD"
	case "dragonfly":
		return "DragonFly"
	case "sunos":
		return "SunOS"
	case "aix":
		return "AIX"
	case "":
		return "Unknown"
	default:
		lower := strings.ToLower(sysname)
		return strings.ToUpper(lower[:1]) + lower[1:]
	}
}

func nativeMachine(machine string) string {
	machine = strings.TrimSpace(machine)
	if machine != "" {
		return machine
	}
	switch runtime.GOARCH {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	case "386":
		return "i686"
	default:
		return runtime.GOARCH
	}
}

func darwinProductVersion() string {
	data, errRead := os.ReadFile("/System/Library/CoreServices/SystemVersion.plist")
	if errRead != nil {
		return ""
	}
	match := darwinProductVersionPattern.FindSubmatch(data)
	if len(match) != 2 {
		return ""
	}
	return strings.TrimSpace(string(match[1]))
}

// DeviceModel returns the native platform device model header value.
func DeviceModel() string {
	sysname, release, _, machine := unameFields()
	system := platformSystemName(sysname)
	arch := nativeMachine(machine)
	if system == "macOS" {
		if version := darwinProductVersion(); version != "" {
			release = version
		}
	}
	if release != "" && arch != "" {
		return fmt.Sprintf("%s %s %s", system, release, arch)
	}
	if release != "" {
		return fmt.Sprintf("%s %s", system, release)
	}
	if arch != "" {
		return fmt.Sprintf("%s %s", system, arch)
	}
	return system
}

// OSVersion returns the native platform uname version header value.
func OSVersion() string {
	_, _, version, _ := unameFields()
	return version
}
