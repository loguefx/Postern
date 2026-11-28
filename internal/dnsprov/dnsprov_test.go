package dnsprov

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestCloudflare(t *testing.T) {
	var mu sync.Mutex
	records := map[string]cfRecord{}
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(403)
			w.Write([]byte(`{"errors":[{"message":"Invalid API Token"}]}`))
			return
		}
		switch {
		case r.URL.Path == "/zones" && r.URL.Query().Get("name") == "example.com":
			w.Write([]byte(`{"result":[{"id":"z1","name":"example.com"}]}`))
		case r.URL.Path == "/zones/z1/dns_records" && r.Method == "GET":
			var out []cfRecord
			for _, rec := range records {
				if rec.Type == r.URL.Query().Get("type") && rec.Name == r.URL.Query().Get("name") {
					out = append(out, rec)
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"result": out})
		case r.URL.Path == "/zones/z1/dns_records" && r.Method == "POST":
			var rec cfRecord
			json.NewDecoder(r.Body).Decode(&rec)
			n++
			rec.ID = string(rune('a' + n))
			records[rec.ID] = rec
			w.Write([]byte(`{"success":true}`))
		case strings.HasPrefix(r.URL.Path, "/zones/z1/dns_records/") && r.Method == "PUT":
			var rec cfRecord
			json.NewDecoder(r.Body).Decode(&rec)
			id := strings.TrimPrefix(r.URL.Path, "/zones/z1/dns_records/")
			rec.ID = id
			records[id] = rec
			w.Write([]byte(`{"success":true}`))
		case strings.HasPrefix(r.URL.Path, "/zones/z1/dns_records/") && r.Method == "DELETE":
			delete(records, strings.TrimPrefix(r.URL.Path, "/zones/z1/dns_records/"))
			w.Write([]byte(`{"success":true}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	old := cfAPI
	cfAPI = srv.URL
	defer func() { cfAPI = old }()

	ctx := context.Background()
	bad, _ := New("cloudflare", "example.com", map[string]string{"token": "wrong"})
	if err := bad.SetTXT(ctx, "_acme-challenge.example.com", "v"); err == nil || !strings.Contains(err.Error(), "didn't accept the token") {
		t.Fatalf("bad token: %v", err)
	}
	p, err := New("cloudflare", "example.com", map[string]string{"token": "tok"})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.SetTXT(ctx, "_acme-challenge.example.com", "abc"); err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 {
		t.Fatalf("records: %+v", records)
	}
	if err := p.DeleteTXT(ctx, "_acme-challenge.example.com", "abc"); err != nil || len(records) != 0 {
		t.Fatalf("delete: %v %+v", err, records)
	}
	p.SetA(ctx, "jellyfin.example.com", "192.168.0.183")
	p.SetA(ctx, "jellyfin.example.com", "192.168.0.184") // updates, doesn't add
	if len(records) != 1 {
		t.Fatalf("A records: %+v", records)
	}
	for _, r := range records {
		if r.Content != "192.168.0.184" || r.Proxied == nil || *r.Proxied {
			t.Fatalf("A record: %+v", r)
		}
	}
	if _, err := New("cloudflare", "example.com", nil); err == nil {
		t.Fatal("no token accepted")
	}
	if _, err := New("duckdns", "example.com", map[string]string{"token": "x"}); err == nil {
		t.Fatal("duckdns accepted a non-duckdns domain")
	}
}

func TestSub(t *testing.T) {
	if sub("_acme-challenge.example.com", "example.com") != "_acme-challenge" || sub("example.com", "example.com") != "" {
		t.Fatal("sub")
	}
}
