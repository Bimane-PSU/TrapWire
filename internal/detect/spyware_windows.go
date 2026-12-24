//go:build windows

package detect

import (
	"debug/pe"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

type ScreenCaptureCandidate struct {
	PID        uint32
	Create     int64
	Name       string
	Path       string
	Indicators []string
}

type imageDirectory struct {
	path  string
	depth int
}

func ScreenCaptureCandidates() ([]ScreenCaptureCandidate, error) {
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
	var out []ScreenCaptureCandidate
	for _, pid := range pids {
		entry := snapshot[pid]
		if pid <= 4 || pid == uint32(os.Getpid()) || procinfo.WindowsCore(pid) {
			continue
		}
		image, err := procinfo.ImagePath(pid)
		if err != nil || skipSystemProcessImage(image, self) {
			continue
		}
		indicators, err := screenCaptureImportIndicators(image)
		if err != nil || len(indicators) == 0 {
			continue
		}
		modules, complete := procinfo.Modules(pid)
		if !complete || !hasModule(modules, "user32.dll") || !hasModule(modules, "gdi32.dll") {
			continue
		}
		out = append(out, ScreenCaptureCandidate{
			PID: pid, Create: entry.CreateTime, Name: entry.Exe, Path: image, Indicators: indicators,
		})
	}
	return out, nil
}

func screenCaptureImportIndicators(image string) ([]string, error) {
	file, err := pe.Open(image)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	imports, err := file.ImportedSymbols()
	if err != nil {
		return nil, err
	}
	return screenCaptureImportEvidence(imports), nil
}

func screenCaptureImportEvidence(imports []string) []string {
	found := map[string]bool{}
	userCapture, gdiCapture := false, false
	for _, symbol := range imports {
		name, library, ok := strings.Cut(symbol, ":")
		if !ok {
			continue
		}
		library = strings.ToLower(library)
		name = strings.ToLower(name)
		switch {
		case library == "user32.dll" && (name == "getdc" || name == "getdesktopwindow" || name == "printwindow"):
			found[name] = true
			userCapture = true
		case library == "gdi32.dll" && (name == "bitblt" || name == "createdibsection" || name == "getdibits"):
			found[name] = true
			gdiCapture = true
		}
	}
	if !userCapture || !gdiCapture {
		return nil
	}
	var indicators []string
	for _, name := range []string{"BitBlt", "CreateDIBSection", "GetDIBits", "GetDC", "GetDesktopWindow", "PrintWindow"} {
		for foundName := range found {
			if strings.EqualFold(name, foundName) {
				indicators = append(indicators, name)
				break
			}
		}
	}
	return indicators
}

// RecentImageFiles counts recent image files without reading their contents.
// It checks each root and one directory level below it, with fixed work caps.
func RecentImageFiles(roots []string, since time.Time) (int, error) {
	return RecentFilesWithExtensions(roots, since, []string{".bmp", ".gif", ".jpeg", ".jpg", ".png", ".tif", ".tiff", ".webp"})
}

// RecentFilesWithExtensions counts recent files without reading their contents.
// It checks each root and one directory level below it, with fixed work caps.
func RecentFilesWithExtensions(roots []string, since time.Time, extensions []string) (int, error) {
	const (
		maxDirectories = 128
		maxEntries     = 10000
	)
	wanted := make(map[string]bool, len(extensions))
	for _, ext := range extensions {
		ext = strings.ToLower(ext)
		if !strings.HasPrefix(ext, ".") {
			ext = "." + ext
		}
		wanted[ext] = true
	}
	seenRoots := map[string]bool{}
	queue := make([]imageDirectory, 0, len(roots))
	for _, root := range roots {
		root = filepath.Clean(root)
		if root == "." || seenRoots[strings.ToLower(root)] {
			continue
		}
		seenRoots[strings.ToLower(root)] = true
		queue = append(queue, imageDirectory{path: root})
	}
	directories, entries, found := 0, 0, 0
	for len(queue) > 0 && directories < maxDirectories && entries < maxEntries {
		dir := queue[0]
		queue = queue[1:]
		items, err := os.ReadDir(dir.path)
		if err != nil {
			if os.IsNotExist(err) || os.IsPermission(err) {
				continue
			}
			return found, err
		}
		directories++
		for _, item := range items {
			entries++
			if entries >= maxEntries {
				break
			}
			if item.IsDir() && dir.depth == 0 && directories+len(queue) < maxDirectories {
				queue = append(queue, imageDirectory{path: filepath.Join(dir.path, item.Name()), depth: 1})
				continue
			}
			if item.IsDir() || !wanted[strings.ToLower(filepath.Ext(item.Name()))] {
				continue
			}
			info, err := item.Info()
			if err != nil || !info.Mode().IsRegular() || info.ModTime().Before(since) {
				continue
			}
			found++
		}
	}
	return found, nil
}

func isImageFile(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".bmp", ".gif", ".jpeg", ".jpg", ".png", ".tif", ".tiff", ".webp":
		return true
	default:
		return false
	}
}
