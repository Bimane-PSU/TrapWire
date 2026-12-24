//go:build windows

package detect

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUSBHIDClassificationAndNewDeviceDiff(t *testing.T) {
	if !isUSBHID([]string{`HID\VID_1234&PID_5678`}, []string{"HID"}, []string{"PCIROOT(0)#USBROOT(0)#USB(3)"}) {
		t.Fatal("USB HID device was not recognized")
	}
	if isUSBHID([]string{`HID\VID_1234&PID_5678`}, []string{"BTHUSB"}, []string{"BTHENUM(4)"}) {
		t.Fatal("Bluetooth HID device was classified as USB")
	}
	old := []HIDDevice{{ID: "existing", Name: "Keyboard"}}
	current := []HIDDevice{old[0], {ID: "new", Name: "USB Keyboard"}}
	added := newlyConnectedHIDs(current, map[string]bool{"existing": true})
	if len(added) != 1 || added[0].ID != "new" {
		t.Fatalf("newlyConnectedHIDs() = %#v", added)
	}
}

func TestHIDShellProcessNames(t *testing.T) {
	for _, name := range []string{"cmd.exe", "powershell.exe", "pwsh.exe"} {
		if !isHIDShellName(name) {
			t.Errorf("isHIDShellName(%q) = false", name)
		}
	}
	if isHIDShellName("explorer.exe") {
		t.Fatal("explorer.exe should not be a shell candidate")
	}
}

func TestRecentFilesWithExtensions(t *testing.T) {
	root := t.TempDir()
	nested := filepath.Join(root, "nested")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"one.exe", "two.bat", "three.ps1", "four.vbs", "image.png"} {
		if err := os.WriteFile(filepath.Join(nested, name), []byte("safe placeholder, not executable"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	count, err := RecentFilesWithExtensions([]string{root}, time.Now().Add(-time.Minute), []string{".exe", ".bat", ".ps1", ".vbs"})
	if err != nil {
		t.Fatal(err)
	}
	if count != 4 {
		t.Fatalf("RecentFilesWithExtensions() = %d, want 4", count)
	}
}
