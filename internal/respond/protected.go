package respond

import "github.com/Mmolokii/trapline/internal/event"

// protectedIDs are Apple programs the Mac can't run without: freezing one
// hangs the login session or the whole system, Trapline included. Read with
// codesign on macOS 27.2.1. Apps that can be frozen and resumed without that
// (Finder, Terminal) are deliberately not here.
var protectedIDs = map[string]bool{
	"com.apple.xpc.launchd":       true,
	"com.apple.WindowServer":      true,
	"com.apple.loginwindow":       true,
	"com.apple.launchservicesd":   true,
	"com.apple.runningboardd":     true,
	"com.apple.UserEventAgent":    true,
	"com.apple.opendirectoryd":    true,
	"com.apple.securityd":         true,
	"com.apple.securityd_system":  true,
	"com.apple.secd":              true,
	"com.apple.trustd":            true,
	"com.apple.tccd":              true,
	"com.apple.amfid":             true,
	"com.apple.taskgated":         true,
	"com.apple.syspolicyd":        true,
	"com.apple.endpointsecurityd": true,
	"com.apple.eslogger":          true, // Trapline's own event source
	"com.apple.kernelmanagerd":    true,
	"com.apple.watchdogd":         true,
	"com.apple.powerd":            true,
	"com.apple.logd":              true,
	"com.apple.configd":           true,
	"com.apple.notifyd":           true,
	"com.apple.distnoted":         true,
	"com.apple.cfprefsd":          true,
	"com.apple.diskarbitrationd":  true,
	"com.apple.containermanagerd": true,
	"com.apple.mDNSResponder":     true,
	"com.apple.audio.coreaudiod":  true,
}

// critical reports whether p is one of them. Any program can claim the
// signing ID, so it must be an intact platform binary too.
func critical(p event.Process) bool {
	return p.PlatformBinary && p.SignatureValid && protectedIDs[p.SigningID]
}
