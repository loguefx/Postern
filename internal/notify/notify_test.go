package notify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNtfy(t *testing.T) {
	var title, body, click, auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		title, body, click, auth = r.Header.Get("Title"), string(b), r.Header.Get("Click"), r.Header.Get("Authorization")
	}))
	defer srv.Close()
	s := Settings{NtfyURL: srv.URL + "/topic", NtfyToken: "tk_1"}
	err := Send(context.Background(), s, Message{Kind: "pr_opened", Title: "Bob opened #1 Fix", Body: "details", URL: "http://x/pulls/1"})
	if err != nil {
		t.Fatal(err)
	}
	if title != "Bob opened #1 Fix" || body != "details" || click != "http://x/pulls/1" || auth != "Bearer tk_1" {
		t.Fatalf("got %q %q %q %q", title, body, click, auth)
	}
	s.Off = map[string]bool{"pr_opened": true}
	title = ""
	Send(context.Background(), s, Message{Kind: "pr_opened", Title: "again"})
	if title != "" {
		t.Fatal("sent a kind that's turned off")
	}
}
