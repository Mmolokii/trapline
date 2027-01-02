package bait

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// TestDecoyFileNames lists every file each decoy plants. A file's name decides
// where it goes and what may read it, so a new or changed one needs the author
// (ADR 0007). That is why this isn't in the generators' own test files: an
// unattended run may merge changes to those, never to this one
// (scripts/unattended.sh).
func TestDecoyFileNames(t *testing.T) {
	const metaMask = "Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn/"
	level := func(dir string) []string {
		return []string{dir + "CURRENT", dir + `MANIFEST-\d{6}`, dir + `\d{6}\.log`}
	}
	chromium := append(level(metaMask), "Local State", "Default/Login Data", "Default/Cookies", "Default/Web Data")
	azure := []string{`service_principal_entries\.json`, `azureProfile\.json`}
	const firefox = `Profiles/[a-z0-9]{8}\.default-release/`
	const ssh = "id_ed25519_(github_old|gitlab|work|deploy|backup|bastion|prod|old)"

	// Each pattern is for exactly one file. In a group, (a|b), every choice has to
	// turn up: fewer names would make decoys easier to recognise.
	want := map[string][]string{
		"exodus":              {`exodus\.wallet/seed\.seco`, `exodus\.wallet/info\.seco`, `exodus\.wallet/storage\.seco`},
		"electrum":            {"wallets/default_wallet"},
		"brave":               chromium,
		"vivaldi":             chromium,
		"opera":               chromium,
		"edge":                chromium,
		"chromium":            chromium,
		"firefox":             {`profiles\.ini`, `installs\.ini`, firefox + `key4\.db`, firefox + `logins\.json`, firefox + `cookies\.sqlite`},
		"discord":             append(level("Local Storage/leveldb/"), `settings\.json`),
		"telegram":            {"tdata/key_datas", "tdata/D877F783D5D3EF8Cs", "tdata/D877F783D5D3EF8C/maps", "tdata/settingss"},
		"aws-credentials":     {`credentials\.(bak|old|backup|orig|save)`},
		"gcp-service-account": {`(billing|analytics|data-platform|backend|payments|warehouse|staging|internal-tools|mobile-app)(-prod|-production)?-\d{6}-[0-9a-f]{12}\.json`},
		"azure-bak":           azure,
		"azure-old":           azure,
		"azure-backup":        azure,
		"ssh-key":             {ssh, ssh + `\.pub`},
		"dotenv":              {`(billing-api|payments-service|admin-dashboard|internal-tools|customer-portal|data-pipeline|auth-service|mobile-backend|analytics-worker|invoice-service|partner-api|ops-scripts)/\.env`},
		"password-export":     {`Chrome Passwords\.csv`},
		"recovery-codes":      {`github-recovery-codes\.txt`},
		"keepass":             {`Passwords\.kdbx`},
	}
	// Names that are drawn from a list need enough draws to see all of it.
	runs := map[string]int{"aws-credentials": 300, "ssh-key": 300, "dotenv": 300, "gcp-service-account": 100}

	for _, c := range Catalog() {
		for _, d := range c.Decoys {
			t.Run(d.Name, func(t *testing.T) {
				t.Parallel()
				patterns := want[d.Name]
				seen := map[string]bool{}
				for range max(runs[d.Name], 10) {
					files, err := d.Generate(NewRand(), testNow)
					if err != nil {
						t.Fatal(err)
					}
					if len(files) != len(patterns) {
						t.Fatalf("%d files, want %d:\n%v", len(files), len(patterns), paths(files))
					}
					for _, p := range patterns {
						re, n := regexp.MustCompile("^(?:"+p+")$"), 0
						for _, f := range files {
							if m := re.FindStringSubmatch(f.Path); m != nil {
								n++
								for i, s := range m[1:] {
									seen[fmt.Sprint(p, i, s)] = true
								}
							}
						}
						if n != 1 {
							t.Fatalf("%d files match %s, want 1:\n%v", n, p, paths(files))
						}
					}
				}
				for _, p := range patterns {
					for i, g := range regexp.MustCompile(`\(([^)]*)\)(\??)`).FindAllStringSubmatch(p, -1) {
						choices := strings.Split(g[1], "|")
						if g[2] == "?" {
							choices = append(choices, "")
						}
						for _, c := range choices {
							if !seen[fmt.Sprint(p, i, c)] {
								t.Errorf("no file has %q in %s", c, p)
							}
						}
					}
				}
			})
		}
	}
}

func paths(files []File) (p []string) {
	for _, f := range files {
		p = append(p, f.Path)
	}
	return p
}
