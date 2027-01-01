package bait

import (
	"io/fs"

	"github.com/Mmolokii/trapline/internal/config"
)

// Severity is a category's default response in enforcing mode.
type Severity string

const (
	// SeverityAlert reports the access but freezes nothing.
	SeverityAlert Severity = "alert"
	// SeverityFreeze freezes the process (and its untrusted ancestors).
	SeverityFreeze Severity = "freeze"
)

// Pick says how many of a category's decoys are planted.
type Pick int

const (
	// PickAll plants every decoy whose placement the safety rules allow.
	PickAll Pick = iota
	// PickOne plants one decoy, chosen at random from those allowed, so
	// installs don't all imitate the same app.
	PickOne
)

// App is an application a decoy imitates. App decoys are planted only when
// the app isn't installed (ADR 0007, rule 3); installed-app detection (#18)
// checks every field.
type App struct {
	// Name is the app's display name.
	Name string
	// Bundles are the .app names to look for in /Applications and
	// ~/Applications.
	Bundles []string
	// BundleIDs are looked up in Launch Services. Empty when unverified:
	// detection then relies on Bundles and the data directory.
	BundleIDs []string
}

// Decoy is one imitated thing: a wallet, a browser profile, a key.
type Decoy struct {
	// Name identifies the decoy in the manifest and the CLI.
	Name string
	// App is set for decoys of an application's data; nil for credential
	// files no app owns.
	App *App
	// Roots are candidate directories, relative to the user's home. The
	// planner uses the first one the safety rules allow. For an App decoy
	// the root is the app's data directory and must not exist.
	Roots []string
	// RootMustExist means the planner may only plant inside an existing
	// root and never creates it (e.g. ~/Developer, which Finder gives a
	// special icon).
	RootMustExist bool
	// DirMode is the permission for directories the writer creates for this
	// decoy (the root and any missing parents). Zero means 0o755.
	DirMode fs.FileMode
	// Generate produces the files. Nil until the decoy's issue lands; the
	// planner skips a decoy without one.
	Generate Generator
}

// Category is a family of decoys with a shared severity.
type Category struct {
	Name     config.Category
	Summary  string
	Severity Severity
	Pick     Pick
	Decoys   []Decoy
}

// Catalog returns the catalog, in config.Categories() order.
//
// Data directories and bundle IDs come from Homebrew's cask definitions
// (their zap stanzas and preference-file names), checked 2026-11-30.
// Exodus has no cask; its bundle ID, com.electron.exodus, is the one macOS
// named when TCC guarded its data folder on macOS 27 (#80). Directory and file modes are set by each generator's issue
// (#15, #16, #17) from what the real app creates.
func Catalog() []Category {
	return []Category{
		{
			Name:     config.CategoryWallet,
			Summary:  "crypto wallets for apps that aren't installed",
			Severity: SeverityFreeze,
			Pick:     PickAll,
			Decoys: []Decoy{
				{
					Name:     "exodus",
					App:      &App{Name: "Exodus", Bundles: []string{"Exodus.app"}, BundleIDs: []string{"com.electron.exodus"}},
					Roots:    []string{"Library/Application Support/Exodus"},
					Generate: GenerateExodusWallet,
				},
				{
					Name: "electrum",
					App: &App{
						Name: "Electrum", Bundles: []string{"Electrum.app"},
						// Preference files in the cask's zap stanza.
						BundleIDs: []string{"Electrum", "org.org.pythonmac.unspecified.Electrum"},
					},
					Roots: []string{".electrum"},
					// Electrum's make_dir creates its folders 0700.
					DirMode:  0o700,
					Generate: GenerateElectrumWallet,
				},
			},
		},
		{
			Name:     config.CategoryBrowser,
			Summary:  "a Chromium-family browser profile for a browser that isn't installed",
			Severity: SeverityFreeze,
			Pick:     PickOne,
			Decoys: []Decoy{
				{
					Name:     "brave",
					App:      &App{Name: "Brave Browser", Bundles: []string{"Brave Browser.app"}, BundleIDs: []string{"com.brave.Browser"}},
					Roots:    []string{"Library/Application Support/BraveSoftware/Brave-Browser"},
					DirMode:  0o700, // Chrome creates its user data folders 0700
					Generate: GenerateChromiumProfile,
				},
				{
					Name:     "vivaldi",
					App:      &App{Name: "Vivaldi", Bundles: []string{"Vivaldi.app"}, BundleIDs: []string{"com.vivaldi.Vivaldi"}},
					Roots:    []string{"Library/Application Support/Vivaldi"},
					DirMode:  0o700, // Chrome creates its user data folders 0700
					Generate: GenerateChromiumProfile,
				},
				{
					Name:     "opera",
					App:      &App{Name: "Opera", Bundles: []string{"Opera.app"}, BundleIDs: []string{"com.operasoftware.Opera"}},
					Roots:    []string{"Library/Application Support/com.operasoftware.Opera"},
					DirMode:  0o700, // Chrome creates its user data folders 0700
					Generate: GenerateChromiumProfile,
				},
				{
					Name:     "edge",
					App:      &App{Name: "Microsoft Edge", Bundles: []string{"Microsoft Edge.app"}, BundleIDs: []string{"com.microsoft.edgemac"}},
					Roots:    []string{"Library/Application Support/Microsoft Edge"},
					DirMode:  0o700, // Chrome creates its user data folders 0700
					Generate: GenerateChromiumProfile,
				},
				{
					Name:     "chromium",
					App:      &App{Name: "Chromium", Bundles: []string{"Chromium.app"}, BundleIDs: []string{"org.chromium.Chromium"}},
					Roots:    []string{"Library/Application Support/Chromium"},
					DirMode:  0o700, // Chrome creates its user data folders 0700
					Generate: GenerateChromiumProfile,
				},
			},
		},
		{
			Name:     config.CategoryFirefox,
			Summary:  "a Firefox profile, if Firefox isn't installed",
			Severity: SeverityFreeze,
			Pick:     PickAll,
			Decoys: []Decoy{{
				Name: "firefox",
				App: &App{
					// The three share a data folder.
					Name:      "Firefox",
					Bundles:   []string{"Firefox.app", "Firefox Developer Edition.app", "Firefox Nightly.app"},
					BundleIDs: []string{"org.mozilla.firefox", "org.mozilla.firefoxdeveloperedition", "org.mozilla.nightly"},
				},
				Roots:    []string{"Library/Application Support/Firefox"},
				DirMode:  0o700,
				Generate: GenerateFirefoxProfile,
			}},
		},
		{
			Name:     config.CategoryMessenger,
			Summary:  "Discord and Telegram sessions for apps that aren't installed",
			Severity: SeverityFreeze,
			Pick:     PickAll,
			Decoys: []Decoy{
				{
					Name:     "discord",
					App:      &App{Name: "Discord", Bundles: []string{"Discord.app"}, BundleIDs: []string{"com.hnc.Discord"}},
					Roots:    []string{"Library/Application Support/discord"},
					DirMode:  0o700, // Electron creates its user data folders 0700
					Generate: GenerateDiscordSession,
				},
				{
					Name: "telegram",
					App: &App{
						// Its own installer calls it Telegram.app, as the other
						// macOS client is called; Homebrew renames it.
						Name: "Telegram Desktop", Bundles: []string{"Telegram Desktop.app", "Telegram.app"},
						BundleIDs: []string{"com.tdesktop.Telegram"},
					},
					Roots:    []string{"Library/Application Support/Telegram Desktop"},
					Generate: GenerateTelegramSession,
				},
			},
		},
		{
			Name:     config.CategoryAWS,
			Summary:  "an AWS credentials backup beside ~/.aws/credentials, never that file",
			Severity: SeverityFreeze,
			Pick:     PickAll,
			Decoys:   []Decoy{{Name: "aws-credentials", Roots: []string{".aws"}, Generate: GenerateAWSCredentials}},
		},
		{
			Name:     config.CategoryGCP,
			Summary:  "a Google Cloud service account key, never in gcloud's own folder",
			Severity: SeverityFreeze,
			Pick:     PickAll,
			// Google's own guides keep keys here. Nothing reads it unless
			// GOOGLE_APPLICATION_CREDENTIALS names the file.
			Decoys: []Decoy{{Name: "gcp-service-account", Roots: []string{".gcp"}, Generate: GenerateGCPServiceAccount}},
		},
		{
			Name:     config.CategoryAzure,
			Summary:  "an old copy of the Azure CLI's folder, never ~/.azure itself",
			Severity: SeverityFreeze,
			Pick:     PickOne, // the folder's name differs between installs
			Decoys: []Decoy{
				{Name: "azure-bak", Roots: []string{".azure.bak"}, Generate: GenerateAzureCLI},
				{Name: "azure-old", Roots: []string{".azure.old"}, Generate: GenerateAzureCLI},
				{Name: "azure-backup", Roots: []string{".azure-backup"}, Generate: GenerateAzureCLI},
			},
		},
		{
			Name:     config.CategorySSH,
			Summary:  "an SSH private key with a name ssh never offers automatically",
			Severity: SeverityFreeze,
			Pick:     PickAll,
			Decoys:   []Decoy{{Name: "ssh-key", Roots: []string{".ssh"}, DirMode: 0o700, Generate: GenerateSSHKey}}, // ssh refuses a group- or world-accessible ~/.ssh
		},
		{
			Name:    config.CategoryEnv,
			Summary: ".env files in a plausible project folder",
			// Alert, not freeze: developers search their own project folders
			// with tools like ripgrep, which Homebrew ships ad-hoc signed, so
			// learning mode would otherwise freeze an ordinary `rg` run.
			Severity: SeverityAlert,
			Pick:     PickOne,
			Decoys: []Decoy{{
				Name: "dotenv",
				// Common top-level project folders. Not ~/Desktop or ~/Documents:
				// iCloud's "Desktop & Documents" sync would upload the decoy and
				// its daemon would touch it.
				Roots:         []string{"Developer", "Projects", "code", "src", "dev", "workspace", "repos", "git", "GitHub"},
				RootMustExist: true,
				Generate:      GenerateDotenv,
			}},
		},
		{
			Name:    config.CategoryDocuments,
			Summary: "saved passwords, recovery codes and a KeePass database in Downloads",
			// Alert, not freeze: people see these files and may open one
			// themselves, with any app they have.
			Severity: SeverityAlert,
			Pick:     PickAll,
			// Not ~/Desktop or ~/Documents, for the reason given for dotenv.
			Decoys: []Decoy{
				{Name: "password-export", Roots: []string{"Downloads"}, RootMustExist: true, Generate: GeneratePasswordExport},
				{Name: "recovery-codes", Roots: []string{"Downloads"}, RootMustExist: true, Generate: GenerateRecoveryCodes},
				{Name: "keepass", Roots: []string{"Downloads"}, RootMustExist: true, Generate: GenerateKeePass},
			},
		},
	}
}
