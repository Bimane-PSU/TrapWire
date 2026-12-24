package ui

import "github.com/vulnix0x4/a-better-antivirus/internal/displayprefs"

func LanguageID() bool {
	p, err := displayprefs.Load(displayprefs.File())
	return err == nil && p.Lang == "id"
}

func Text(indonesian bool, english, translated string) string {
	if indonesian {
		return translated
	}
	return english
}
