//go:build windows

package detect

import (
	"debug/pe"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

type KeyloggerCandidate struct {
	PID        uint32
	Create     int64
	Name       string
	Path       string
	Indicators []string
}

func KeyloggerCandidates() ([]KeyloggerCandidate, error) {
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
	var out []KeyloggerCandidate
	for _, pid := range pids {
		entry := snapshot[pid]
		if pid <= 4 || pid == uint32(os.Getpid()) || procinfo.WindowsCore(pid) {
			continue
		}
		image, err := procinfo.ImagePath(pid)
		if err != nil || skipSystemProcessImage(image, self) {
			continue
		}
		indicators, err := keyboardImportIndicators(image)
		if err != nil || len(indicators) == 0 {
			continue
		}
		modules, complete := procinfo.Modules(pid)
		if !complete || !hasModule(modules, "user32.dll") {
			continue
		}
		out = append(out, KeyloggerCandidate{
			PID: pid, Create: entry.CreateTime, Name: entry.Exe, Path: image, Indicators: indicators,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out, nil
}

func skipSystemProcessImage(image, self string) bool {
	if image == "" || strings.HasPrefix(image, `\\`) {
		return true
	}
	if self != "" && strings.EqualFold(filepath.Clean(image), filepath.Clean(self)) {
		return true
	}
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	root = strings.TrimRight(filepath.Clean(root), `\/`)
	return strings.HasPrefix(strings.ToLower(filepath.Clean(image)), strings.ToLower(root+`\`))
}

func hasModule(modules []string, name string) bool {
	for _, module := range modules {
		if strings.EqualFold(filepath.Base(module), name) {
			return true
		}
	}
	return false
}

func keyboardImportIndicators(image string) ([]string, error) {
	file, err := pe.Open(image)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	imports, err := file.ImportedSymbols()
	if err != nil {
		return nil, err
	}
	return keyboardImportEvidence(imports), nil
}

func keyboardImportEvidence(imports []string) []string {
	found := map[string]bool{}
	for _, symbol := range imports {
		name, library, ok := strings.Cut(symbol, ":")
		if !ok || !strings.EqualFold(library, "user32.dll") {
			continue
		}
		switch {
		case strings.EqualFold(name, "GetAsyncKeyState"):
			found["GetAsyncKeyState"] = true
		case strings.EqualFold(name, "SetWindowsHookExA"), strings.EqualFold(name, "SetWindowsHookExW"):
			found["SetWindowsHookEx"] = true
		}
	}
	var indicators []string
	for _, name := range []string{"SetWindowsHookEx", "GetAsyncKeyState"} {
		if found[name] {
			indicators = append(indicators, name)
		}
	}
	return indicators
}
