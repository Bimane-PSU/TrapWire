//go:build windows

package detect

import (
	"reflect"
	"testing"
)

func TestKeyboardImportEvidence(t *testing.T) {
	tests := []struct {
		name    string
		imports []string
		want    []string
	}{
		{
			name:    "hook and polling imports",
			imports: []string{"SetWindowsHookExW:USER32.dll", "GetAsyncKeyState:user32.dll"},
			want:    []string{"SetWindowsHookEx", "GetAsyncKeyState"},
		},
		{
			name:    "unrelated or other-library imports",
			imports: []string{"SetWindowsHookExA:other.dll", "GetKeyState:user32.dll"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := keyboardImportEvidence(test.imports); !reflect.DeepEqual(got, test.want) {
				t.Fatalf("got %v, want %v", got, test.want)
			}
		})
	}
}

func TestSkipKeyloggerPathExcludesSystemSelfAndRemotePaths(t *testing.T) {
	t.Setenv("SystemRoot", `C:\Windows`)
	for _, path := range []string{
		`C:\Windows\System32\input.exe`,
		`C:\TrapWire\trapwire.exe`,
		`\\server\share\input.exe`,
	} {
		self := ""
		if path == `C:\TrapWire\trapwire.exe` {
			self = path
		}
		if !skipSystemProcessImage(path, self) {
			t.Errorf("did not skip %q", path)
		}
	}
	if skipSystemProcessImage(`C:\Users\demo\AppData\Local\Temp\input.exe`, "") {
		t.Fatal("did not accept a local non-system candidate path")
	}
}
