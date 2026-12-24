package notify

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type telegramRoundTripper func(*http.Request) (*http.Response, error)

func (f telegramRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestTelegramNotifierReadsEnvironmentAndBuildsPayload(t *testing.T) {
	token := strings.Repeat("x", 24)
	t.Setenv("TRAPWIRE_TG_TOKEN", " "+token+" ")
	t.Setenv("TRAPWIRE_TG_CHAT_ID", " 12345 ")

	n := NewTelegramNotifierFromEnv()
	if !n.Enabled() || n.BotToken != token || n.ChatID != "12345" {
		t.Fatalf("unexpected notifier config: %+v", n)
	}
	if n.Client.Timeout != 10*time.Second {
		t.Fatalf("client timeout = %s, want 10s", n.Client.Timeout)
	}

	var payload map[string]string
	n.Client = &http.Client{Transport: telegramRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("unexpected request: %s %s, content-type %q", r.Method, r.URL, r.Header.Get("Content-Type"))
		}
		if !strings.HasSuffix(r.URL.Path, "/sendMessage") {
			t.Errorf("unexpected endpoint path: %s", r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode request payload: %v", err)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
			Header:     make(http.Header),
		}, nil
	})}

	err := n.SendWords(Words{
		Style:  StyleDanger,
		Head:   "Alert_title!",
		Body:   "Process [demo].",
		Reason: "Suspicious activity",
		Alert:  "20261224-205234-abcd",
	})
	if err != nil {
		t.Fatal(err)
	}
	if payload["chat_id"] != "12345" || payload["parse_mode"] != "MarkdownV2" {
		t.Fatalf("unexpected payload fields: %+v", payload)
	}
	for _, part := range []string{
		"🚨 *TRAPWIRE — Alert\\_title\\!*",
		"Process \\[demo\\]\\.",
		"_Alasan: Suspicious activity_",
		"ID Alert: `20261224-205234-abcd`",
	} {
		if !strings.Contains(payload["text"], part) {
			t.Errorf("payload text %q does not contain %q", payload["text"], part)
		}
	}
}

func TestTelegramNotifierDisabledDoesNotSend(t *testing.T) {
	t.Setenv("TRAPWIRE_TG_TOKEN", "")
	t.Setenv("TRAPWIRE_TG_CHAT_ID", "")

	n := NewTelegramNotifierFromEnv()
	n.Client = &http.Client{Transport: telegramRoundTripper(func(*http.Request) (*http.Response, error) {
		t.Fatal("disabled notifier attempted a request")
		return nil, nil
	})}
	if err := n.SendWords(Words{Head: "test"}); err != nil {
		t.Fatal(err)
	}
}

func TestTelegramNotifierRedactsTokenFromTransportError(t *testing.T) {
	token := strings.Repeat("z", 24)
	n := &TelegramNotifier{
		BotToken: token,
		ChatID:   "12345",
		Client: &http.Client{Transport: telegramRoundTripper(func(r *http.Request) (*http.Response, error) {
			return nil, errors.New("request failed for " + r.URL.String())
		})},
	}
	err := n.SendWords(Words{Head: "test"})
	if err == nil || strings.Contains(err.Error(), token) {
		t.Fatalf("transport error was missing or exposed token: %v", err)
	}
}
