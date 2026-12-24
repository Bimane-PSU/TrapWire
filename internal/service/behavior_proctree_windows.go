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
	"github.com/vulnix0x4/a-better-antivirus/internal/netrec"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

const (
	processTreeScanInterval = 10 * time.Second
	tunnelNetworkLookback   = 2 * time.Minute
)

type processBehaviorHit struct {
	candidate detect.ProcessTreeCandidate
	what      string
	domain    string
}

func (s *server) watchProcessTree(ctx context.Context) {
	ticker := time.NewTicker(processTreeScanInterval)
	defer ticker.Stop()
	seen := map[string]time.Time{}
	networkUnavailableLogged := false
	scan := func() {
		now := time.Now()
		for key, lastSeen := range seen {
			if now.Sub(lastSeen) > time.Hour {
				delete(seen, key)
			}
		}
		byProcess := map[string]*processBehaviorHit{}
		candidates, err := detect.ProcessTreeCandidates()
		if err != nil {
			s.log.Printf("process-tree scan: %v", err)
		} else {
			for _, candidate := range candidates {
				key := processBehaviorKey(candidate.ChildPID, candidate.ChildCreate)
				byProcess[key] = &processBehaviorHit{candidate: candidate, what: "process-tree"}
			}
		}

		if s.netRec == nil || !s.netRec.Running() {
			if !networkUnavailableLogged {
				s.log.Printf("tunnel-domain correlation unavailable: the network recorder is not running")
				networkUnavailableLogged = true
			}
		} else {
			networkUnavailableLogged = false
			s.addTunnelHits(now, byProcess)
		}

		for key, hit := range byProcess {
			if _, ok := seen[key]; ok {
				continue
			}
			detail := fmt.Sprintf(
				"parent PID %d (%s) -> child PID %d (%s); command line: %s",
				hit.candidate.ParentPID, hit.candidate.ParentPath, hit.candidate.ChildPID,
				hit.candidate.ChildPath, hit.candidate.CommandLine,
			)
			if hit.domain != "" {
				detail += "; tunnel destination: " + hit.domain
			}
			if len(hit.candidate.Indicators) > 0 {
				detail += "; indicators: " + strings.Join(hit.candidate.Indicators, ", ")
			}
			name := behaviorProcessName(hit.candidate.ChildName, hit.candidate.ChildPath)
			alert := s.newBehaviorAlert(hit.what, hit.candidate.ChildPID, hit.candidate.ChildCreate,
				hit.candidate.ChildPath, hit.candidate.ParentPID, hit.candidate.ParentPath,
				hit.candidate.CommandLine, name, detail)
			if err := s.saveBehaviorAlert(alert); err != nil {
				s.log.Printf("save process-tree alert for pid %d: %v", hit.candidate.ChildPID, err)
				continue
			}
			seen[key] = now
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

func (s *server) addTunnelHits(now time.Time, hits map[string]*processBehaviorHit) {
	snapshot, err := procinfo.Snapshot()
	if err != nil {
		s.log.Printf("tunnel process snapshot: %v", err)
		return
	}
	members := make([]netrec.Member, 0, len(snapshot))
	for _, entry := range snapshot {
		if entry.CreateTime > 0 {
			members = append(members, netrec.Member{PID: entry.PID, Start: procinfo.CreateTimeAt(entry.CreateTime)})
		}
	}
	from := now.Add(-tunnelNetworkLookback)
	result := s.netRec.Query(netrec.Query{Members: members, From: from, To: now})
	if !result.Running {
		return
	}
	for _, sent := range result.Sends {
		domain := detect.TunnelDomain(sent.NameSince(from))
		if domain == "" || sent.LAN || sent.Bytes <= 0 && sent.Sends <= 0 || officialDeveloperTool(sent.Image) {
			continue
		}
		entry, ok := snapshot[sent.PID]
		if !ok || entry.CreateTime <= 0 {
			continue
		}
		key := processBehaviorKey(sent.PID, entry.CreateTime)
		hit := hits[key]
		if hit == nil {
			parentPath := ""
			parent, parentOK := snapshot[entry.PPID]
			if parentOK {
				parentPath, _ = procinfo.ImagePath(parent.PID)
			}
			image := sent.Image
			if image == "" {
				image, _ = procinfo.ImagePath(sent.PID)
			}
			commandLine, _ := procinfo.CommandLine(sent.PID)
			hit = &processBehaviorHit{
				what: "tunnel",
				candidate: detect.ProcessTreeCandidate{
					ParentPID: entry.PPID, ParentName: parent.Exe, ParentPath: parentPath,
					ChildPID: sent.PID, ChildCreate: entry.CreateTime, ChildName: entry.Exe,
					ChildPath: image, CommandLine: commandLine,
				},
			}
			hits[key] = hit
		} else {
			hit.what = "tunnel"
		}
		hit.domain = domain
	}
}

func officialDeveloperTool(image string) bool {
	switch strings.ToLower(filepath.Base(strings.ReplaceAll(image, "/", `\`))) {
	case "code.exe", "windowsterminal.exe", "devenv.exe", "idea64.exe", "goland64.exe":
		return true
	default:
		return false
	}
}

func processBehaviorKey(pid uint32, create int64) string {
	return fmt.Sprintf("%d:%d", pid, create)
}

func (s *server) newBehaviorAlert(what string, pid uint32, create int64, image string,
	parentPID uint32, parentImage, commandLine, name, detail string) *alerts.Alert {
	now := time.Now()
	var process *alerts.Process
	if pid != 0 && image != "" {
		process = &alerts.Process{
			PID: pid, Image: image, CreateTime: create, CommandLine: commandLine,
		}
		if parentPID != 0 {
			process.Parents = []procinfo.Parent{{PID: parentPID, Image: parentImage}}
		}
	}
	return &alerts.Alert{
		ID: alerts.NewID(now), Time: now, Kind: alerts.KindPrivacy, Tier: config.TierWarn,
		Title: "Suspicious process-tree or tunnel behavior", Summary: detail,
		Status: alerts.StatusNoted, Process: process,
		Privacy: &alerts.Privacy{What: what, App: name, Detail: detail},
	}
}

func (s *server) saveBehaviorAlert(alert *alerts.Alert) error {
	s.applyBehaviorPolicy(alert)
	return s.savePrivacyAlert(alert)
}

func (s *server) applyBehaviorPolicy(alert *alerts.Alert) {
	s.mu.Lock()
	var actions []config.Action
	if s.cfg != nil {
		actions = append(actions, s.cfg.ActionsFor(alert.Tier)...)
	}
	s.mu.Unlock()
	for _, action := range actions {
		switch action {
		case config.ActionFreeze:
			s.freezeBehaviorAlert(alert)
		case config.ActionBlockProgram:
			s.blockBehaviorProgram(alert)
		default:
			alert.AddAction(action, fmt.Errorf("this action is not supported for behavior alerts"), "")
			s.log.Printf("behavior alert %s: configured action %s is unsupported", alert.ID, action)
		}
	}
}

func (s *server) freezeBehaviorAlert(alert *alerts.Alert) {
	if alert.Process == nil || alert.Process.PID == 0 {
		alert.AddAction(config.ActionFreeze, fmt.Errorf("no live process was identified"), "")
		return
	}
	pid := alert.Process.PID
	if alert.Process.CreateTime > 0 {
		create, err := procinfo.CreateTime(pid)
		if err != nil || create != alert.Process.CreateTime {
			if err == nil {
				err = fmt.Errorf("the process ID now belongs to a different process")
			}
			alert.AddAction(config.ActionFreeze, err, "")
			return
		}
	}
	frozen, err := s.suspendTree(pid)
	if len(frozen) > 0 {
		now := time.Now()
		var frozenRecords []config.FrozenProcess
		var recordErr error
		for _, frozenPID := range frozen {
			create, createErr := procinfo.CreateTime(frozenPID)
			if createErr != nil {
				recordErr = createErr
				break
			}
			image, _ := procinfo.ImagePath(frozenPID)
			frozenRecords = append(frozenRecords, config.FrozenProcess{
				PID: frozenPID, CreateTime: create, Image: image, AlertID: alert.ID, Since: now,
			})
		}
		if recordErr == nil {
			recordErr = s.UpdateState(func(st *config.State) error {
				st.Frozen = append(st.Frozen, frozenRecords...)
				return nil
			})
		}
		if recordErr != nil {
			s.log.Printf("record frozen processes for alert %s: %v; resuming them", alert.ID, recordErr)
			for _, frozenPID := range frozen {
				if resumeErr := procinfo.Resume(frozenPID); resumeErr != nil {
					s.log.Printf("resume unrecorded process %d: %v", frozenPID, resumeErr)
				}
			}
			alert.AddAction(config.ActionFreeze, fmt.Errorf("could not save the recovery record: %w", recordErr), "")
			return
		}
		for _, frozenPID := range frozen {
			alert.Process.TreePIDs = append(alert.Process.TreePIDs, frozenPID)
		}
		alert.Status = "open"
		detail := fmt.Sprintf("%d process(es) frozen", len(frozen))
		if err != nil {
			detail += "; partial freeze: " + err.Error()
		}
		alert.AddAction(config.ActionFreeze, nil, detail)
		return
	}
	if err == nil {
		err = fmt.Errorf("no process was frozen")
	}
	alert.AddAction(config.ActionFreeze, err, fmt.Sprintf("%d process(es) frozen", len(frozen)))
}

func (s *server) blockBehaviorProgram(alert *alerts.Alert) {
	if alert.Process == nil || alert.Process.Image == "" {
		alert.AddAction(config.ActionBlockProgram, fmt.Errorf("no executable path was identified"), "")
		return
	}
	image := alert.Process.Image
	if !detect.IsUserWritableProcessPath(image) {
		alert.AddAction(config.ActionBlockProgram, fmt.Errorf("refused to block a non-user-writable executable"), "")
		return
	}
	if err := s.BlockProgram(image); err != nil {
		alert.AddAction(config.ActionBlockProgram, err, "")
		return
	}
	now := time.Now()
	if err := s.UpdateState(func(st *config.State) error {
		st.Blocked = append(st.Blocked, config.BlockedProgram{Path: image, AlertID: alert.ID, Since: now})
		return nil
	}); err != nil {
		s.log.Printf("record blocked program for alert %s: %v", alert.ID, err)
		alert.AddAction(config.ActionBlockProgram, fmt.Errorf("blocked, but could not save the recovery record: %w", err), image)
		return
	}
	alert.Status = "open"
	alert.AddAction(config.ActionBlockProgram, nil, image)
}
