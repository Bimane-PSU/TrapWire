//go:build windows

package service

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/netrec"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

const (
	screenScanInterval  = time.Minute
	screenImageWindow   = 2 * time.Minute
	minimumRecentImages = 3
)

func (s *server) watchScreenCapture(ctx context.Context) {
	ticker := time.NewTicker(screenScanInterval)
	defer ticker.Stop()
	seen := map[string]bool{}
	checked := map[string]time.Time{}
	scan := func() {
		if s.netRec == nil || !s.netRec.Running() {
			return
		}
		now := time.Now()
		from := now.Add(-screenImageWindow)
		roots, err := screenCaptureRoots()
		if err != nil {
			s.log.Printf("screen-capture image roots: %v", err)
		}
		imageCount, err := detect.RecentImageFiles(roots, from)
		if err != nil {
			s.log.Printf("screen-capture image scan: %v", err)
			return
		}
		if imageCount < minimumRecentImages {
			return
		}
		candidates, err := detect.ScreenCaptureCandidates()
		if err != nil {
			s.log.Printf("screen-capture process scan: %v", err)
			return
		}
		members := make([]netrec.Member, 0, len(candidates))
		byPID := make(map[uint32]detect.ScreenCaptureCandidate, len(candidates))
		for _, candidate := range candidates {
			if candidate.Create <= 0 {
				continue
			}
			key := fmt.Sprintf("%d:%d", candidate.PID, candidate.Create)
			if seen[key] {
				continue
			}
			members = append(members, netrec.Member{PID: candidate.PID, Start: procinfo.CreateTimeAt(candidate.Create)})
			byPID[candidate.PID] = candidate
		}
		if len(members) == 0 {
			return
		}
		result := s.netRec.Query(netrec.Query{Members: members, From: from, To: now})
		if !result.Running {
			return
		}
		for key, lastChecked := range checked {
			if now.Sub(lastChecked) > time.Hour {
				delete(checked, key)
			}
		}
		for _, sent := range result.Sends {
			candidate, ok := byPID[sent.PID]
			if !ok || sent.LAN || sent.Bytes <= 0 && sent.Sends <= 0 {
				continue
			}
			key := fmt.Sprintf("%d:%d", candidate.PID, candidate.Create)
			if now.Sub(checked[key]) < 5*time.Minute {
				continue
			}
			checked[key] = now
			if !s.isBackgroundProcess(candidate.PID) {
				continue
			}
			name := behaviorProcessName(candidate.Name, candidate.Path)
			detail := fmt.Sprintf("%s; %d recent image files; outbound network activity", strings.Join(candidate.Indicators, ", "), imageCount)
			err := s.savePrivacyHeuristic(
				candidate.PID, candidate.Path, name, "spyware",
				name+" may be capturing the screen",
				"A background process imports screen-capture APIs while recent image files and outbound network activity were observed. These combined signals are heuristic, not proof of spyware.",
				detail,
			)
			if err != nil {
				s.log.Printf("save screen-capture alert for pid %d: %v", candidate.PID, err)
				continue
			}
			seen[key] = true
		}
	}
	scan()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			scan()
		}
	}
}

func screenCaptureRoots() ([]string, error) {
	roots := []string{os.TempDir(), os.Getenv("APPDATA")}
	drive := os.Getenv("SystemDrive")
	if drive == "" {
		drive = `C:`
	}
	usersDir := filepath.Join(drive+`\`, "Users")
	profiles, err := os.ReadDir(usersDir)
	if err != nil {
		if os.IsNotExist(err) || os.IsPermission(err) {
			return roots, nil
		}
		return roots, err
	}
	for _, profile := range profiles {
		if !profile.IsDir() {
			continue
		}
		base := filepath.Join(usersDir, profile.Name(), "AppData")
		roots = append(roots,
			filepath.Join(base, "Local", "Temp"),
			filepath.Join(base, "Roaming"),
		)
	}
	return roots, nil
}
