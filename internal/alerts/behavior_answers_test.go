package alerts

import (
	"reflect"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestBehaviorPrivacyAlertAnswersWhenContained(t *testing.T) {
	a := &Alert{
		ID: "20260401-120000-abcd", Kind: KindPrivacy, Status: "open",
		Process: &Process{PID: 4242, Image: `C:\Users\alice\Downloads\runner.exe`},
		Privacy: &Privacy{What: "tunnel"},
	}
	st := config.NewState()
	st.Frozen = []config.FrozenProcess{{PID: a.Process.PID, AlertID: a.ID}}
	if got := Answers(a, st); !reflect.DeepEqual(got, []string{"kill", "resume"}) {
		t.Fatalf("Answers() = %v, want kill and resume", got)
	}

	a.Privacy.What = "keylogger"
	if got := Answers(a, st); len(got) != 0 {
		t.Fatalf("non-containment privacy alert got answers %v", got)
	}
}
