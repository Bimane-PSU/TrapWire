package notify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// TelegramNotifier mengirim peringatan TrapWire ke Telegram Bot API.
type TelegramNotifier struct {
	BotToken string
	ChatID   string
	Client   *http.Client
}

// NewTelegramNotifierFromEnv membaca konfigurasi dari environment variable
// agar token tidak ikut ter-push ke GitHub.
func NewTelegramNotifierFromEnv() *TelegramNotifier {
	return &TelegramNotifier{
		BotToken: strings.TrimSpace(os.Getenv("TRAPWIRE_TG_TOKEN")),
		ChatID:   strings.TrimSpace(os.Getenv("TRAPWIRE_TG_CHAT_ID")),
		Client: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

func (t *TelegramNotifier) Enabled() bool {
	return t != nil && t.BotToken != "" && t.ChatID != ""
}

// SendWords mengirim struct Words bawaan notify ke Telegram.
func (t *TelegramNotifier) SendWords(w Words) error {
	if !t.Enabled() {
		return nil
	}

	var icon string
	switch w.Style {
	case StyleStopped:
		icon = "🛑"
	case StyleDanger:
		icon = "🚨"
	case StyleWarn:
		icon = "⚠️"
	case StyleTest:
		icon = "🧪"
	default:
		icon = "ℹ️"
	}

	var parts []string
	parts = append(parts, fmt.Sprintf("%s *TRAPWIRE — %s*", icon, escapeMarkdownV2(w.Head)))
	if w.Body != "" {
		parts = append(parts, escapeMarkdownV2(w.Body))
	}
	if w.Reason != "" {
		parts = append(parts, fmt.Sprintf("_Alasan: %s_", escapeMarkdownV2(w.Reason)))
	}
	if w.Alert != "" {
		parts = append(parts, fmt.Sprintf("ID Alert: `%s`", escapeMarkdownV2Code(w.Alert)))
	}

	return t.sendRaw(strings.Join(parts, "\n\n"))
}

func (t *TelegramNotifier) sendRaw(text string) error {
	url := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", t.BotToken)
	payload := map[string]string{
		"chat_id":    t.ChatID,
		"text":       text,
		"parse_mode": "MarkdownV2",
	}

	jsonBody, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	client := t.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}

	resp, err := client.Post(url, "application/json", bytes.NewBuffer(jsonBody))
	if err != nil {
		return fmt.Errorf("send Telegram notification: %s", strings.ReplaceAll(err.Error(), t.BotToken, "[redacted]"))
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		return fmt.Errorf("telegram API status %s", resp.Status)
	}
	return nil
}

func escapeMarkdownV2(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '_', '*', '[', ']', '(', ')', '~', '`', '>', '#', '+', '-', '=', '|', '{', '}', '.', '!', '\\':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func escapeMarkdownV2Code(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	return strings.ReplaceAll(s, "`", "\\`")
}