//go:build windows

package service

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

const (
	hidBurstScanInterval = 2 * time.Second
	hidBurstWindow       = 15 * time.Second
	hidBurstFileMinimum  = 3
)

type hidIncident struct {
	device  detect.HIDDevice
	at      time.Time
	alerted bool
}

func (s *server) watchHIDBurst(ctx context.Context) {
	ticker := time.NewTicker(hidBurstScanInterval)
	defer ticker.Stop()
	known := map[string]bool{}
	initialized := false
	var incidents []hidIncident

	scan := func() {
		now := time.Now()
		devices, err := detect.PresentUSBHIDDevices()
		if err != nil {
			s.log.Printf("USB HID scan: %v", err)
		} else {
			current := make(map[string]bool, len(devices))
			for _, device := range devices {
				current[device.ID] = true
				if initialized && !known[device.ID] {
					incidents = append(incidents, hidIncident{device: device, at: now})
				}
			}
			known, initialized = current, true
		}

		roots, rootsErr := hidBurstRoots()
		if rootsErr != nil {
			s.log.Printf("HID file-burst roots: %v", rootsErr)
		}
		active := incidents[:0]
		for _, incident := range incidents {
			if now.Sub(incident.at) > hidBurstWindow {
				continue
			}
			if incident.alerted {
				active = append(active, incident)
				continue
			}
			processes, processErr := detect.ShellProcessesStartedSince(incident.at, now)
			if processErr != nil {
				s.log.Printf("HID-correlated process scan: %v", processErr)
			}
			if len(processes) > 0 {
				process := processes[0]
				parentImage, _ := procinfo.ImagePath(process.PPID)
				detail := fmt.Sprintf(
					"new USB HID device %q; shell process PID %d started within %s; parent PID %d (%s); command line: %s",
					incident.device.Name, process.PID, now.Sub(incident.at).Round(time.Second),
					process.PPID, parentImage, process.CommandLine,
				)
				alert := s.newBehaviorAlert("hid", process.PID, process.Create, process.Path,
					process.PPID, parentImage, process.CommandLine, process.Name, detail)
				if err := s.saveBehaviorAlert(alert); err != nil {
					s.log.Printf("save HID process alert for pid %d: %v", process.PID, err)
				} else {
					incident.alerted = true
				}
				active = append(active, incident)
				continue
			}
			if rootsErr != nil {
				active = append(active, incident)
				continue
			}
			files, fileErr := detect.RecentFilesWithExtensions(roots, incident.at, []string{".exe", ".bat", ".ps1", ".vbs"})
			if fileErr != nil {
				s.log.Printf("HID-correlated file scan: %v", fileErr)
				active = append(active, incident)
				continue
			}
			if files >= hidBurstFileMinimum {
				detail := fmt.Sprintf(
					"new USB HID device %q; %d executable or script files appeared in user-data folders within %s",
					incident.device.Name, files, now.Sub(incident.at).Round(time.Second),
				)
				alert := s.newBehaviorAlert("hid", 0, 0, "", 0, "", "",
					"USB HID device", detail)
				if err := s.saveBehaviorAlert(alert); err != nil {
					s.log.Printf("save HID file-burst alert: %v", err)
				} else {
					incident.alerted = true
				}
			}
			active = append(active, incident)
		}
		incidents = active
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

func hidBurstRoots() ([]string, error) {
	roots, err := screenCaptureRoots()
	if err != nil {
		return roots, err
	}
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
		if profile.IsDir() {
			roots = append(roots, filepath.Join(usersDir, profile.Name(), "Downloads"))
		}
	}
	return roots, nil
}
