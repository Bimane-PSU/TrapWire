//go:build windows

package service

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/notify"
)

const keyloggerScanInterval = 5 * time.Minute

func (s *server) watchBehavior(ctx context.Context) {
	go s.safe("keyboard monitoring scan", func() { s.watchKeylogger(ctx) })
	go s.safe("screen capture scan", func() { s.watchScreenCapture(ctx) })
	go s.safe("process-tree and tunnel scan", func() { s.watchProcessTree(ctx) })
	go s.safe("new HID and file-burst scan", func() { s.watchHIDBurst(ctx) })
}

func (s *server) watchKeylogger(ctx context.Context) {
	ticker := time.NewTicker(keyloggerScanInterval)
	defer ticker.Stop()
	seen := map[string]bool{}
	scan := func() {
		candidates, err := detect.KeyloggerCandidates()
		if err != nil {
			s.log.Printf("keyboard-monitoring scan: %v", err)
			return
		}
		for _, candidate := range candidates {
			if candidate.Create <= 0 {
				continue
			}
			key := fmt.Sprintf("%d:%d", candidate.PID, candidate.Create)
			if seen[key] || !s.isBackgroundProcess(candidate.PID) {
				continue
			}
			name := behaviorProcessName(candidate.Name, candidate.Path)
			detail := strings.Join(candidate.Indicators, ", ")
			err := s.savePrivacyHeuristic(
				candidate.PID, candidate.Path, name, "keylogger",
				name+" may monitor keyboard input",
				"A background process imports keyboard-monitoring APIs. This is a heuristic indicator, not proof of keylogging.",
				detail,
			)
			if err != nil {
				s.log.Printf("save keyboard-monitoring alert for pid %d: %v", candidate.PID, err)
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

func (s *server) isBackgroundProcess(pid uint32) bool {
	visible, known := s.VisibleWindow([]uint32{pid})
	return known && !visible
}

func (s *server) savePrivacyHeuristic(pid uint32, image, name, what, title, summary, detail string) error {
	now := time.Now()
	alert := &alerts.Alert{
		ID: alerts.NewID(now), Time: now, Kind: alerts.KindPrivacy,
		Tier: config.TierWarn, Title: title, Summary: summary, Status: alerts.StatusNoted,
		Process: &alerts.Process{PID: pid, Image: image},
		Privacy: &alerts.Privacy{What: what, App: name, Detail: detail},
	}
	return s.savePrivacyAlert(alert)
}

func (s *server) savePrivacyAlert(alert *alerts.Alert) error {
	if err := s.SaveAlert(alert); err != nil {
		return err
	}
	s.NotifyDesktop(alert)
	s.sendTelegramAlert(alert)
	return nil
}

func (s *server) sendTelegramAlert(alert *alerts.Alert) {
	tg := notify.NewTelegramNotifierFromEnv()
	if !tg.Enabled() {
		return
	}
	words := notify.PlanFor(alert).In(notify.PickedLanguage())
	go func() {
		if err := tg.SendWords(words); err != nil {
			s.log.Printf("Telegram alert %s: %v", alert.ID, err)
		}
	}()
}

func behaviorProcessName(name, image string) string {
	if name == "" {
		return filepath.Base(image)
	}
	return name
}
