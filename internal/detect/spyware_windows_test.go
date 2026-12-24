//go:build windows

package detect

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestScreenCaptureImportEvidence(t *testing.T) {
	imports := []string{"BitBlt:GDI32.dll", "GetDC:USER32.dll", "GetAsyncKeyState:user32.dll", "GetDIBits:other.dll"}
	want := []string{"BitBlt", "GetDC"}
	if got := screenCaptureImportEvidence(imports); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got := screenCaptureImportEvidence([]string{"GetDC:user32.dll"}); len(got) != 0 {
		t.Fatalf("accepted only a user32 import: %v", got)
	}
}

func TestRecentImageFilesCountsRecentImagesWithinOneSubdirectory(t *testing.T) {
	root := t.TempDir()
	nested := filepath.Join(root, "captures")
	if err := os.Mkdir(nested, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"one.png", "two.jpg", "three.bmp", "not-an-image.exe"} {
		if err := os.WriteFile(filepath.Join(nested, name), []byte("safe test data"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(nested, "three.bmp"), old, old); err != nil {
		t.Fatal(err)
	}
	got, err := RecentImageFiles([]string{root, root}, time.Now().Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if got != 2 {
		t.Fatalf("got %d recent image files, want 2", got)
	}
}
