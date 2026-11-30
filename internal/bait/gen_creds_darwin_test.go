//go:build darwin

package bait

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The real OpenSSH accepts the generated key: ssh-keygen derives the same
// public key from it, and fingerprints it.
func TestSSHKeygenAcceptsGeneratedKey(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not installed")
	}
	dir := t.TempDir()
	for seed := range byte(5) {
		files := genOnce(t, GenerateSSHKey, seed)
		p := filepath.Join(dir, files[0].Path)
		if err := os.WriteFile(p, files[0].Content, 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		out, err := exec.CommandContext(ctx, keygen, "-y", "-f", p).Output()
		cancel()
		if err != nil {
			t.Fatalf("ssh-keygen -y rejected the key: %v", err)
		}
		pub := strings.Fields(string(files[1].Content))
		got := strings.Fields(string(out))
		if len(got) < 2 || got[0] != pub[0] || got[1] != pub[1] {
			t.Errorf("ssh-keygen derived %q, .pub has %q", out, files[1].Content)
		}
		ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
		fp, err := exec.CommandContext(ctx, keygen, "-l", "-f", p).Output()
		cancel()
		if err != nil || !strings.Contains(string(fp), "(ED25519)") {
			t.Errorf("ssh-keygen -l: %q, %v", fp, err)
		}
	}
}
