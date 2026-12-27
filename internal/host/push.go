package host

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	pushTTL          = 7 * 24 * time.Hour
	pushMaxAge       = time.Minute
	maxSubscriptions = 128
)

var (
	pushToken    = regexp.MustCompile(`^(?:[0-9a-f]{2}){32,128}$`)
	pushComputer = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	pushSession  = regexp.MustCompile(`^[a-z0-9]{10}$`)
	appleID      = regexp.MustCompile(`^[A-Z0-9]{10}$`)
)

// Phones sharing a paired key still have separate APNs tokens.
type pushKey struct{ device, token string }

type subscription struct {
	pushKey
	computer       string
	sandbox        bool
	since, expires time.Time
}

type pushRegistry struct {
	mu   sync.Mutex
	subs map[pushKey]*subscription
}

// StartPush is called once before serving. A missing or unusable signing key
// must not prevent local access to the computer.
func (s *Server) StartPush(ctx context.Context) {
	path, id, team := os.Getenv("ZOXOT_APNS_KEY"), os.Getenv("ZOXOT_APNS_KEY_ID"), os.Getenv("ZOXOT_APNS_TEAM")
	if path == "" && id == "" && team == "" {
		return
	}
	provider := newAPNS(path, id, team)
	if provider == nil {
		s.logf("push disabled: check the APNs signing key, key ID and team ID")
		return
	}
	s.push = &pushRegistry{subs: make(map[pushKey]*subscription)}
	go s.pollPush(ctx, provider)
}

func (s *Server) subscribePush(w http.ResponseWriter, r *http.Request) {
	if s.push == nil {
		writeError(w, http.StatusServiceUnavailable, errors.New("push is not configured"))
		return
	}
	var req struct {
		Token    string `json:"token"`
		Computer string `json:"computer"`
		Sandbox  *bool  `json:"sandbox"`
		Enabled  *bool  `json:"enabled"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !pushToken.MatchString(req.Token) || !pushComputer.MatchString(req.Computer) || req.Sandbox == nil || req.Enabled == nil {
		writeError(w, http.StatusBadRequest, errors.New("invalid push subscription"))
		return
	}
	device, err := s.Auth.Check(r)
	if err != nil {
		writeError(w, authStatus(err), errors.New("could not verify device"))
		return
	}
	if !s.push.update(pushKey{device, req.Token}, req.Computer, *req.Sandbox, *req.Enabled, time.Now()) {
		writeError(w, http.StatusTooManyRequests, errors.New("too many push subscriptions"))
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (p *pushRegistry) update(key pushKey, computer string, sandbox, enabled bool, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !enabled {
		delete(p.subs, key)
		return true
	}
	since := now
	if old := p.subs[key]; old != nil {
		if old.sandbox == sandbox && old.computer == computer && now.Before(old.expires) {
			since = old.since
		}
	} else {
		count := 0
		for k := range p.subs {
			if k.device == key.device {
				count++
			}
		}
		if count >= 16 || len(p.subs) >= maxSubscriptions {
			return false
		}
	}
	p.subs[key] = &subscription{key, computer, sandbox, since, now.Add(pushTTL)}
	return true
}

// A late APNs rejection must not delete a newer registration.
func (p *pushRegistry) remove(sub *subscription) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.subs[sub.pushKey] == sub {
		delete(p.subs, sub.pushKey)
	}
}

func (p *pushRegistry) active(auth *Auth, now time.Time) ([]*subscription, error) {
	p.mu.Lock()
	var subs []*subscription
	for key, sub := range p.subs {
		if now.Before(sub.expires) {
			subs = append(subs, sub)
		} else {
			delete(p.subs, key)
		}
	}
	p.mu.Unlock()
	if len(subs) == 0 {
		return nil, nil
	}
	// Check the pairing file once per poll, even with many phones.
	devices, err := auth.loadDevices()
	if err != nil {
		return nil, err
	}
	paired := make(map[string]bool, len(devices))
	for _, d := range devices {
		paired[d.ID] = true
	}
	active := subs[:0]
	for _, sub := range subs {
		if paired[sub.device] {
			active = append(active, sub)
		} else {
			p.remove(sub)
		}
	}
	return active, nil
}

type pushEvent struct {
	session, message string
	at               time.Time
}

type pushTracker struct {
	states   map[string]string
	finished map[string]bool
}

func (t *pushTracker) changes(live []Summary, paths []string, historyErr error) []pushEvent {
	var events []pushEvent
	states := make(map[string]string)
	for _, row := range live {
		if row.Source != "zoxot" || !pushSession.MatchString(row.ID) || row.Status == nil {
			continue
		}
		state := row.Status.State
		states[row.ID] = state
		if t.states[row.ID] == state {
			continue
		}
		var message string
		switch state {
		case "blocked":
			message = "A session needs your attention."
		case "done":
			message = "A task is done."
		case "error":
			message = "A session reported an error."
		default:
			continue
		}
		// Replay after a restart sets Status but not Updated. A new
		// session may already be blocked when its watcher first attaches.
		at := row.Updated
		if at.Before(row.Created) {
			at = row.Created
		}
		events = append(events, pushEvent{row.ID, message, at})
	}
	t.states = states
	if historyErr != nil {
		return events
	}
	// The filenames contain both fields. Don't open command or output files.
	finished := make(map[string]bool, len(paths))
	for _, path := range paths {
		name := filepath.Base(path)
		if !finishedFile.MatchString(name) {
			continue
		}
		finished[name] = true
		if t.finished[name] {
			continue
		}
		stamp, id, _ := strings.Cut(strings.TrimSuffix(name, ".job"), "-")
		if ns, err := strconv.ParseInt(stamp, 10, 64); err == nil {
			events = append(events, pushEvent{id, "A session finished.", time.Unix(0, ns)})
		}
	}
	t.finished = finished
	return events
}

type pushDelivery struct {
	sub   *subscription
	event pushEvent
}

func (s *Server) pollPush(ctx context.Context, provider *apns) {
	// One sender and a bounded queue so Apple can't stall the watcher
	// or make a burst of session exits spawn a goroutine per phone.
	queue := make(chan pushDelivery, maxSubscriptions)
	go func() {
		defer provider.transport.CloseIdleConnections()
		for d := range queue {
			if ctx.Err() != nil {
				return
			}
			s.deliverPush(ctx, provider, d)
		}
	}()
	defer close(queue)
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	var tracker pushTracker
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.scanPush(&tracker, queue)
		}
	}
}

func (s *Server) scanPush(tracker *pushTracker, queue chan<- pushDelivery) {
	subs, err := s.push.active(s.Auth, time.Now())
	if err != nil {
		return
	}
	if len(subs) == 0 {
		*tracker = pushTracker{}
		return
	}
	live := s.Sessions.List()
	paths, err := finishedFiles(s.Sessions.Dir, time.Now())
	now := time.Now()
	for _, event := range tracker.changes(live, paths, err) {
		if event.at.After(now) || now.Sub(event.at) > pushMaxAge {
			continue
		}
		for _, sub := range subs {
			if !event.at.After(sub.since) {
				continue
			}
			select {
			case queue <- pushDelivery{sub, event}:
			default:
				return
			}
		}
	}
}

func (s *Server) deliverPush(ctx context.Context, provider *apns, d pushDelivery) {
	sub := d.sub
	s.push.mu.Lock()
	current := s.push.subs[sub.pushKey]
	s.push.mu.Unlock()
	now := time.Now()
	if current == nil || current.since != sub.since || !now.Before(current.expires) || now.Sub(d.event.at) > pushMaxAge {
		return
	}
	// Fail closed on unreadable pairing state, not just explicit revocation.
	if _, err := s.Auth.device(sub.device); err != nil {
		return
	}
	if invalid := provider.send(ctx, current, d.event); invalid {
		s.push.remove(current)
	}
}

// Only the delivery worker signs requests. APNs limits how often a
// connection can change provider tokens and rejects tokens after an hour.
type apns struct {
	key       *ecdsa.PrivateKey
	id, team  string
	transport interface {
		http.RoundTripper
		CloseIdleConnections()
	}
	jwt    string
	issued time.Time
}

func newAPNS(path, id, team string) *apns {
	if !appleID.MatchString(id) || !appleID.MatchString(team) {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(*ecdsa.PrivateKey)
	if err != nil || !ok || key.Curve != elliptic.P256() {
		return nil
	}
	var protocols http.Protocols
	protocols.SetHTTP2(true)
	return &apns{key: key, id: id, team: team, transport: &http.Transport{
		Protocols: &protocols, IdleConnTimeout: 2 * time.Minute,
	}}
}

func (a *apns) authorization(now time.Time) (string, error) {
	if a.jwt != "" && !now.Before(a.issued) && now.Sub(a.issued) < 45*time.Minute {
		return a.jwt, nil
	}
	encode := base64.RawURLEncoding.EncodeToString
	header := fmt.Sprintf(`{"alg":"ES256","kid":%q}`, a.id)
	claims := fmt.Sprintf(`{"iss":%q,"iat":%d}`, a.team, now.Unix())
	input := encode([]byte(header)) + "." + encode([]byte(claims))
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, a.key, digest[:])
	if err != nil {
		return "", err
	}
	var sig [64]byte
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	a.jwt, a.issued = "bearer "+input+"."+encode(sig[:]), now
	return a.jwt, nil
}

// send reports whether APNs permanently rejected the device token. Never
// log transport errors: the device token is part of the request URL.
func (a *apns) send(ctx context.Context, sub *subscription, event pushEvent) (invalid bool) {
	auth, err := a.authorization(time.Now())
	if err != nil {
		return false
	}
	body, _ := json.Marshal(map[string]any{
		"computer": sub.computer, "session": event.session,
		"aps": map[string]any{"alert": map[string]string{"title": "Zoxot", "body": event.message}, "sound": "default"},
	})
	host := "https://api.push.apple.com"
	if sub.sandbox {
		host = "https://api.sandbox.push.apple.com"
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, host+"/3/device/"+sub.token, bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("apns-topic", "com.zoxobit.zoxot")
	req.Header.Set("apns-push-type", "alert")
	req.Header.Set("apns-priority", "10")
	req.Header.Set("apns-expiration", "0")
	// RoundTrip never follows redirects. The transport has no proxy.
	resp, err := a.transport.RoundTrip(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusBadRequest {
		var failure struct{ Reason string }
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&failure)
		return failure.Reason == "BadDeviceToken" || failure.Reason == "DeviceTokenNotForTopic"
	}
	return resp.StatusCode == http.StatusGone
}
