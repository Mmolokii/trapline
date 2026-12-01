package policy

// Default rules: Apple services that open every file on the disk as part of
// their job, so they open baits too. Signing IDs were read with `codesign
// -dv` from the binaries on macOS 27.2.1 (2026-12-01); all are platform
// binaries. Spotlight's mds and mdworker_shared were measured opening every
// new decoy within ~2 s of planting (#80, ADR 0013).
//
// Deliberately absent: QuickLook's spacebar preview
// (com.apple.quicklook.QuickLookUIService). Thumbnails are made in the
// background whenever Finder shows a folder; a preview renders a decoy's
// contents because someone asked for it, so it's reported (BUILD_PROMPT M3
// lists "QuickLook preview" among the cases to detect).
var defaultRules = []Rule{
	{Name: "Spotlight", SigningID: "com.apple.mds", PlatformBinary: true, Why: "Spotlight's metadata server indexes every file"},
	{Name: "Spotlight", SigningID: "com.apple.mds_stores", PlatformBinary: true, Why: "Spotlight's index store"},
	{Name: "Spotlight", SigningID: "com.apple.mdworker", PlatformBinary: true, Why: "Spotlight importer"},
	{Name: "Spotlight", SigningID: "com.apple.mdworker_shared", PlatformBinary: true, Why: "Spotlight importer for shared file types"},
	{Name: "Spotlight", SigningID: "com.apple.mdsync", PlatformBinary: true, Why: "Spotlight index sync"},
	{Name: "Time Machine", SigningID: "com.apple.backupd", PlatformBinary: true, Why: "Time Machine backs up every file"},
	{Name: "Time Machine", SigningID: "com.apple.backupd-helper", PlatformBinary: true, Why: "Time Machine's scheduler"},
	{Name: "QuickLook thumbnails", SigningID: "com.apple.quicklook.ThumbnailsAgent", PlatformBinary: true, Why: "makes Finder's thumbnails in the background"},
	{Name: "QuickLook thumbnails", SigningID: "com.apple.QuickLookDaemon", PlatformBinary: true, Why: "QuickLook's thumbnail daemon"},
	{Name: "iCloud Drive", SigningID: "com.apple.bird", PlatformBinary: true, Why: "syncs documents with iCloud Drive"},
	{Name: "File Provider", SigningID: "com.apple.fileproviderd", PlatformBinary: true, Why: "serves iCloud and other file providers"},
	{Name: "CloudKit", SigningID: "com.apple.cloudd", PlatformBinary: true, Why: "iCloud sync"},
}

// DefaultAllowlist returns the built-in rules.
func DefaultAllowlist() Allowlist {
	a, err := NewAllowlist(defaultRules)
	if err != nil {
		panic(err) // a bug in defaultRules; TestRuleValidate checks every one
	}
	return a
}
