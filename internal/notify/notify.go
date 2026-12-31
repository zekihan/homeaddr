// Package notify reports events to Alertmanager, which routes them on.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Event is one informational alert; Alertmanager resolves it after Lasts.
type Event struct {
	Name        string
	Summary     string
	Description string
	Lasts       time.Duration
}

type alert struct {
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations"`
	StartsAt    time.Time         `json:"startsAt"` //nolint:tagliatelle // Alertmanager's API field name
	EndsAt      time.Time         `json:"endsAt"`   //nolint:tagliatelle // Alertmanager's API field name
}

// Alertmanager posts events to one Alertmanager's v2 API.
type Alertmanager struct {
	HTTP *http.Client
	URL  string
	Now  func() time.Time
}

// Send posts the event as an alert that starts now.
func (a *Alertmanager) Send(ctx context.Context, event Event) error {
	if a.URL == "" {
		return errors.New("alertmanager URL is required")
	}
	now := time.Now
	if a.Now != nil {
		now = a.Now
	}
	start := now().UTC()
	payload, err := json.Marshal([]alert{{
		Labels: map[string]string{
			"alertname": event.Name, "severity": "info", "instance": "homeaddr",
		},
		Annotations: map[string]string{
			"summary": event.Summary, "description": event.Description,
		},
		StartsAt: start,
		EndsAt:   start.Add(event.Lasts),
	}})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		strings.TrimSuffix(a.URL, "/")+"/api/v2/alerts",
		bytes.NewReader(payload),
	)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.Request != nil && resp.Request.Method != http.MethodPost {
		return fmt.Errorf("alertmanager redirected POST to %s", resp.Request.Method)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("alertmanager returned HTTP %d", resp.StatusCode)
	}
	return nil
}
