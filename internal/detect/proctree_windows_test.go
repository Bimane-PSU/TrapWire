//go:build windows

package detect

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

func TestProcessTreeEvidence(t *testing.T) {
	tests := []struct {
		name            string
		parentPath      string
		childName       string
		childPath       string
		commandLine     string
		parentSignature provenance.Result
		want            bool
	}{
		{
			name:       "untrusted parent starts shell",
			parentPath: `C:\Users\alice\Downloads\game.exe`, childName: "cmd.exe",
			childPath: `C:\Windows\System32\cmd.exe`, want: true,
		},
		{
			name:       "hidden command flag",
			parentPath: `C:\Program Files\Runner\runner.exe`, childName: "powershell.exe",
			childPath:       `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
			commandLine:     `powershell.exe -WindowStyle Hidden -Command Write-Output safe`,
			parentSignature: provenance.Result{Valid: true, Signer: "Example Corp"}, want: true,
		},
		{
			name:       "tunnel executable",
			parentPath: `C:\Program Files\Runner\runner.exe`, childName: "ngrok.exe",
			childPath:       `C:\Program Files\ngrok\ngrok.exe`,
			parentSignature: provenance.Result{Valid: true, Signer: "Example Corp"}, want: true,
		},
		{
			name:       "ordinary shell launch",
			parentPath: `C:\Program Files\Runner\runner.exe`, childName: "cmd.exe",
			childPath:       `C:\Windows\System32\cmd.exe`,
			parentSignature: provenance.Result{Valid: true, Signer: "Example Corp"}, want: false,
		},
		{
			name:       "unverified publisher",
			parentPath: `C:\Games\unknown.exe`, childName: "pwsh.exe",
			childPath: `C:\Program Files\PowerShell\pwsh.exe`, want: true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := processTreeEvidence(test.parentPath, test.childName, test.childPath,
				test.commandLine, test.parentSignature)
			if (len(got) > 0) != test.want {
				t.Fatalf("processTreeEvidence() = %v, want suspicious=%v", got, test.want)
			}
		})
	}
}

func TestProcessTreeEncodedCommandIndicator(t *testing.T) {
	if !hasHiddenCommandIndicator(`powershell.exe -eNc d3JpdGUtb3V0cHV0`) {
		t.Fatal("encoded-command option not recognized")
	}
	if hasHiddenCommandIndicator(`powershell.exe -Command Write-Output safe`) {
		t.Fatal("ordinary command was marked hidden or encoded")
	}
}

func TestTunnelDomainMatchesOnlyExpectedSuffixes(t *testing.T) {
	tests := []struct {
		name string
		want string
	}{
		{"edge.ngrok.io", "edge.ngrok.io"},
		{"edge.ngrok-free.app:443", "edge.ngrok-free.app"},
		{"host.trycloudflare.com / unrelated.example", "host.trycloudflare.com"},
		{"dev.localtunnel.me", "dev.localtunnel.me"},
		{"ngrok.io.attacker.example", ""},
		{"example.org", ""},
	}
	for _, test := range tests {
		if got := TunnelDomain(test.name); got != test.want {
			t.Errorf("TunnelDomain(%q) = %q, want %q", test.name, got, test.want)
		}
	}
}

func TestTrustedParentsRequireExpectedIdentity(t *testing.T) {
	t.Setenv("WINDIR", `C:\Windows`)
	if !trustedParent("explorer.exe", `C:\Windows\explorer.exe`, "", provenance.Result{}) {
		t.Fatal("Windows Explorer was not trusted at its system path")
	}
	if trustedParent("explorer.exe", `C:\Users\alice\Downloads\explorer.exe`, "", provenance.Result{}) {
		t.Fatal("a renamed user executable was trusted as Explorer")
	}
	if !trustedParent("Code.exe", `C:\Program Files\Microsoft VS Code\Code.exe`, "",
		provenance.Result{Valid: true, Signer: "Microsoft Corporation"}) {
		t.Fatal("signed Code.exe was not trusted")
	}
	if trustedParent("Code.exe", `C:\Games\Code.exe`, "",
		provenance.Result{Valid: true, Signer: "Example Corp"}) {
		t.Fatal("a non-Microsoft Code.exe was trusted")
	}
	if !isShellOrTunnel("ngrok.exe") {
		t.Fatal("ngrok.exe is not recognized as a tunnel process")
	}
}
