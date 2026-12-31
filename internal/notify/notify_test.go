package notify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSendPostsAnInformationalAlertThatResolvesItself(t *testing.T) {
	var got []alert
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v2/alerts" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
	}))
	t.Cleanup(server.Close)
	start := time.Date(2026, time.December, 9, 3, 0, 0, 0, time.UTC)
	manager := &Alertmanager{
		HTTP: server.Client(),
		URL:  server.URL + "/",
		Now:  func() time.Time { return start },
	}
	err := manager.Send(
		t.Context(),
		Event{Name: "X", Summary: "s", Description: "d", Lasts: time.Hour},
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Labels["alertname"] != "X" || got[0].Labels["severity"] != "info" ||
		got[0].Annotations["summary"] != "s" || !got[0].StartsAt.Equal(start) ||
		!got[0].EndsAt.Equal(start.Add(time.Hour)) {
		t.Fatalf("posted %+v", got)
	}
}

func TestSendReportsRejection(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(server.Close)
	manager := &Alertmanager{HTTP: server.Client(), URL: server.URL}
	if err := manager.Send(t.Context(), Event{Name: "X"}); err == nil {
		t.Fatal("accepted HTTP 400")
	}
	if err := (&Alertmanager{HTTP: server.Client()}).Send(
		t.Context(),
		Event{Name: "X"},
	); err == nil {
		t.Fatal("accepted an empty URL")
	}
}

func TestSendRequiresAPostAfterRedirect(t *testing.T) {
	for status, wantMethod := range map[int]string{
		http.StatusMovedPermanently:  http.MethodGet,
		http.StatusTemporaryRedirect: http.MethodPost,
	} {
		var method string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v2/alerts" {
				http.Redirect(w, r, "/api/v2/alerts/", status)
				return
			}
			method = r.Method
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(server.Close)
		manager := &Alertmanager{
			HTTP: server.Client(),
			URL:  server.URL,
			Now:  func() time.Time { return time.Unix(100, 0) },
		}
		err := manager.Send(t.Context(), Event{Name: "X", Lasts: time.Hour})
		if method != wantMethod || (err == nil) != (wantMethod == http.MethodPost) {
			t.Errorf("redirect %d: final method=%s err=%v", status, method, err)
		}
	}
}
