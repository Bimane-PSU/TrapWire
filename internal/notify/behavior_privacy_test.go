package notify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/i18n"
)

func TestBehaviorPrivacyWordsDoNotExposeProcessCommandLine(t *testing.T) {
	for _, what := range []string{"process-tree", "tunnel", "hid"} {
		a := &alerts.Alert{
			ID: "20260401-120000-abcd", Kind: alerts.KindPrivacy, Tier: config.TierWarn,
			Status: alerts.StatusNoted,
			Process: &alerts.Process{PID: 42, Image: `C:\Users\alice\Downloads\runner.exe`,
				CommandLine: `runner.exe --token do-not-send-this`},
			Privacy: &alerts.Privacy{What: what, App: "runner.exe",
				Detail: `command line: --token do-not-send-this; tunnel destination: edge.ngrok.io`},
		}
		for _, lang := range i18n.Languages {
			words := PlanFor(a).In(lang)
			if words.Head == "" || words.Body == "" || words.Reason == "" {
				t.Errorf("%s/%s: incomplete words: %+v", what, lang, words)
			}
			if strings.Contains(words.Head+words.Body+words.Reason, "do-not-send-this") ||
				strings.Contains(words.Head+words.Body+words.Reason, "edge.ngrok.io") {
				t.Errorf("%s/%s: process detail leaked into notification: %+v", what, lang, words)
			}
		}
	}
}

func TestContainedBehaviorPrivacyPlanIncludesConfiguredActions(t *testing.T) {
	a := &alerts.Alert{
		ID: "20260401-120000-abcd", Kind: alerts.KindPrivacy, Tier: config.TierWarn,
		Status: "open", Process: &alerts.Process{PID: 42, Image: `C:\Users\alice\Downloads\runner.exe`},
		Privacy: &alerts.Privacy{What: "tunnel", App: "runner.exe"},
		Actions: []alerts.ActionResult{
			{Action: config.ActionFreeze, OK: true},
			{Action: config.ActionBlockProgram, OK: true},
		},
	}
	words := PlanFor(a).In("id")
	if words.Style != StyleStopped || !strings.Contains(words.Body, "memutus koneksi internetnya") {
		t.Fatalf("contained alert words = %+v", words)
	}
	if len(words.Buttons) < 3 || words.Buttons[0].Kind != ButtonMalware || words.Buttons[1].Kind != ButtonMine {
		t.Fatalf("contained alert buttons = %+v", words.Buttons)
	}
}
