package bait

import "strings"

// autoRead lists paths, relative to the home directory, that real tools read
// on their own (ADR 0007, rule 2). A decoy there would be used by the tool,
// breaking it and raising an alert on every run. Decoys go next to them under
// plausible names instead (~/.ssh/id_ed25519_github_old, ~/.aws/credentials.bak).
//
// Matching is case-insensitive because APFS is by default. A dir entry covers
// everything below it.
//
// ssh reads only the exact default identity names, not every id_* file, so
// the list names them one by one (ADR 0007's "~/.ssh/id_*" is shorthand).
var autoRead = []struct {
	path   string
	dir    bool
	reader string
}{
	{path: ".ssh/id_rsa", reader: "ssh (default identity)"},
	{path: ".ssh/id_dsa", reader: "ssh (default identity)"},
	{path: ".ssh/id_ecdsa", reader: "ssh (default identity)"},
	{path: ".ssh/id_ecdsa_sk", reader: "ssh (default identity)"},
	{path: ".ssh/id_ed25519", reader: "ssh (default identity)"},
	{path: ".ssh/id_ed25519_sk", reader: "ssh (default identity)"},
	{path: ".ssh/id_xmss", reader: "ssh (default identity)"},
	{path: ".ssh/config", reader: "ssh"},
	{path: ".ssh/known_hosts", reader: "ssh"},
	{path: ".ssh/authorized_keys", reader: "sshd"},
	{path: ".ssh/authorized_keys2", reader: "sshd"},
	{path: ".ssh/rc", reader: "sshd"},
	{path: ".ssh/environment", reader: "sshd"},
	{path: ".aws/credentials", reader: "the AWS CLI and SDKs"},
	{path: ".aws/config", reader: "the AWS CLI and SDKs"},
	{path: ".aws/sso", dir: true, reader: "the AWS CLI (SSO token cache)"},
	{path: ".aws/cli", dir: true, reader: "the AWS CLI (credential cache)"},
	{path: ".netrc", reader: "curl, git and ftp"},
	{path: ".npmrc", reader: "npm"},
	{path: ".yarnrc", reader: "yarn"},
	{path: ".pypirc", reader: "pip and twine"},
	{path: ".gitconfig", reader: "git"},
	{path: ".git-credentials", reader: "git (credential store)"},
	{path: ".config/git", dir: true, reader: "git"},
	{path: ".docker/config.json", reader: "Docker"},
	{path: ".kube/config", reader: "kubectl"},
	{path: ".config/gh", dir: true, reader: "the GitHub CLI"},
	{path: ".config/gcloud", dir: true, reader: "gcloud"},
	{path: ".azure", dir: true, reader: "the Azure CLI"},
	{path: ".gnupg", dir: true, reader: "gpg"},
	{path: ".pgpass", reader: "psql and libpq"},
	{path: ".my.cnf", reader: "mysql"},
	{path: ".terraformrc", reader: "Terraform"},
	{path: ".terraform.d", dir: true, reader: "Terraform"},
}

// autoReadBy reports whether rel (slash-separated, relative to home) is read
// automatically by a real tool, and by which.
func autoReadBy(rel string) (string, bool) {
	for _, e := range autoRead {
		if strings.EqualFold(rel, e.path) {
			return e.reader, true
		}
		if e.dir && len(rel) > len(e.path) && rel[len(e.path)] == '/' && strings.EqualFold(rel[:len(e.path)], e.path) {
			return e.reader, true
		}
	}
	return "", false
}
