//go:build windows

package detect

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

type ProcessTreeCandidate struct {
	ParentPID   uint32
	ParentName  string
	ParentPath  string
	ChildPID    uint32
	ChildCreate int64
	ChildName   string
	ChildPath   string
	CommandLine string
	Indicators  []string
}

func ProcessTreeCandidates() ([]ProcessTreeCandidate, error) {
	snapshot, err := procinfo.Snapshot()
	if err != nil {
		return nil, err
	}
	self, _ := os.Executable()
	pids := make([]uint32, 0, len(snapshot))
	for pid := range snapshot {
		pids = append(pids, pid)
	}
	sort.Slice(pids, func(i, j int) bool { return pids[i] < pids[j] })

	var out []ProcessTreeCandidate
	for _, pid := range pids {
		child := snapshot[pid]
		parent, ok := snapshot[child.PPID]
		if !ok || child.PPID == 0 || child.PPID == child.PID ||
			child.PID <= 4 || child.PID == uint32(os.Getpid()) || procinfo.WindowsCore(child.PID) ||
			!isShellOrTunnel(child.Exe) ||
			parent.CreateTime > child.CreateTime && parent.CreateTime != 0 && child.CreateTime != 0 {
			continue
		}
		parentPath, _ := procinfo.ImagePath(parent.PID)
		var parentSignature provenance.Result
		if parentPath != "" {
			parentSignature = provenance.Verify(parentPath)
		} else {
			parentSignature.Unknown = true
		}
		if trustedParent(parent.Exe, parentPath, self, parentSignature) {
			continue
		}
		childPath, err := procinfo.ImagePath(child.PID)
		if err != nil {
			childPath = child.Exe
		}
		commandLine, _ := procinfo.CommandLine(child.PID)
		indicators := processTreeEvidence(parentPath, child.Exe, childPath, commandLine, parentSignature)
		if len(indicators) == 0 {
			continue
		}
		out = append(out, ProcessTreeCandidate{
			ParentPID: parent.PID, ParentName: parent.Exe, ParentPath: parentPath,
			ChildPID: child.PID, ChildCreate: child.CreateTime, ChildName: child.Exe,
			ChildPath: childPath, CommandLine: commandLine, Indicators: indicators,
		})
	}
	return out, nil
}

func processTreeEvidence(parentPath, childName, childPath, commandLine string,
	parentSignature provenance.Result) []string {
	if !isShellOrTunnel(childName) {
		return nil
	}
	var indicators []string
	if !parentSignature.Valid && !parentSignature.Unknown {
		indicators = append(indicators, "parent executable is not signed by a trusted publisher")
	}
	if IsUserWritableProcessPath(parentPath) {
		indicators = append(indicators, "parent executable is in a user-writable folder")
	}
	if IsUserWritableProcessPath(childPath) {
		indicators = append(indicators, "child executable is in a user-writable folder")
	}
	if hasHiddenCommandIndicator(commandLine) {
		indicators = append(indicators, "hidden or encoded command-line option")
	}
	if strings.EqualFold(filepath.Base(strings.ReplaceAll(childName, "/", `\`)), "ngrok.exe") {
		indicators = append(indicators, "tunneling executable")
	}
	return indicators
}

func trustedParent(name, image, self string, signature provenance.Result) bool {
	if self != "" && sameWindowsPath(image, self) {
		return true
	}
	switch strings.ToLower(filepath.Base(strings.ReplaceAll(name, "/", `\`))) {
	case "explorer.exe":
		windowsDir := os.Getenv("WINDIR")
		return windowsDir != "" && sameWindowsPath(image, filepath.Join(windowsDir, "explorer.exe"))
	case "windowsterminal.exe", "code.exe":
		return signature.Valid && strings.Contains(strings.ToLower(signature.Signer), "microsoft")
	default:
		return false
	}
}

func isShellOrTunnel(name string) bool {
	switch strings.ToLower(filepath.Base(strings.ReplaceAll(name, "/", `\`))) {
	case "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "ngrok.exe":
		return true
	default:
		return false
	}
}

func hasHiddenCommandIndicator(commandLine string) bool {
	fields := strings.Fields(strings.ToLower(commandLine))
	for i, field := range fields {
		switch strings.Trim(field, `"'`) {
		case "-enc", "-encodedcommand":
			return true
		case "-windowstyle", "-w":
			if i+1 < len(fields) && strings.Contains(strings.Trim(fields[i+1], `"'`), "hidden") {
				return true
			}
		}
	}
	return false
}

func IsUserWritableProcessPath(path string) bool {
	path = strings.ToLower(strings.ReplaceAll(filepath.Clean(path), "/", `\`))
	for _, marker := range []string{`\downloads\`, `\desktop\`, `\appdata\local\temp\`, `\appdata\roaming\`, `\temp\`} {
		if strings.Contains(path, marker) {
			return true
		}
	}
	return false
}

func sameWindowsPath(a, b string) bool {
	return strings.EqualFold(filepath.Clean(strings.ReplaceAll(a, "/", `\`)), filepath.Clean(strings.ReplaceAll(b, "/", `\`)))
}

func TunnelDomain(name string) string {
	for _, part := range strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return r == '/' || r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n'
	}) {
		host := strings.Trim(strings.TrimSpace(part), ".")
		if i := strings.LastIndex(host, ":"); i >= 0 {
			host = host[:i]
		}
		for _, suffix := range []string{"ngrok.io", "ngrok-free.app", "trycloudflare.com", "localtunnel.me"} {
			if host == suffix || strings.HasSuffix(host, "."+suffix) {
				return host
			}
		}
	}
	return ""
}
