package host

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const testPushComputer = "AF012345-6789-ABCD-EF01-23456789ABCD"

func pushServer(t *testing.T) *Server {
	t.Helper()
	state := State{Dir: t.TempDir()}
	if err := state.SaveDevices([]Device{{ID: "phone"}, {ID: "other"}}); err != nil {
		t.Fatal(err)
	}
	a := NewAuth(state, "test")
	for _, id := range []string{"phone", "other"} {
		a.tokens[id] = token{device: id, expires: time.Now().Add(time.Hour)}
	}
	m := NewSessions(shortTemp(t), "", "", "")
	t.Cleanup(m.Close)
	return &Server{Auth: a, Sessions: m, push: &pushRegistry{subs: make(map[pushKey]*subscription)}}
}

func TestPushSubscriptions(t *testing.T) {
	s := pushServer(t)
	s.push = nil
	h := s.Handler()
	first, second := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	body := map[string]any{"token": first, "computer": testPushComputer, "enabled": true, "sandbox": false}
	post := func(id string, want int) {
		t.Helper()
		b, _ := json.Marshal(body)
		r := httptest.NewRequest("POST", "/v1/push", strings.NewReader(string(b)))
		r.Header.Set("Authorization", "Bearer "+id)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want || want == 200 && strings.TrimSpace(w.Body.String()) != `{"ok":true}` {
			t.Fatalf("POST /v1/push: status %d, want %d and expected response", w.Code, want)
		}
	}
	post("unknown", 401)
	post("phone", 503)
	s.push = &pushRegistry{subs: make(map[pushKey]*subscription)}
	for _, bad := range []string{"", strings.ToUpper(first), first + "a", first + "/bad", strings.Repeat("ff", 129)} {
		body["token"] = bad
		post("phone", 400)
	}
	body["token"] = first
	body["computer"] = "not a UUID"
	post("phone", 400)
	body["computer"] = testPushComputer
	delete(body, "enabled")
	post("phone", 400)
	body["enabled"] = true
	body["sandbox"] = nil
	post("phone", 400)
	body["sandbox"] = true
	post("phone", 200)
	post("phone", 200)
	body["token"] = second
	post("phone", 200)
	post("other", 200)
	if len(s.push.subs) != 3 {
		t.Fatal("subscription did not use both identity and token")
	}
	body["enabled"] = false
	post("phone", 200)
	post("phone", 200)
	if len(s.push.subs) != 2 || s.push.subs[pushKey{"phone", first}] == nil || s.push.subs[pushKey{"other", second}] == nil {
		t.Fatal("disable removed the wrong subscription")
	}
}

func TestPushTransitions(t *testing.T) {
	var tracker pushTracker
	row := Summary{ID: "1234567890", Source: "zoxot", Updated: time.Now(), Command: "private", Dir: "/private"}
	for _, step := range []struct {
		state string
		want  string
	}{
		{"working", ""}, {"blocked", "A session needs your attention."}, {"blocked", ""},
		{"working", ""}, {"blocked", "A session needs your attention."},
		{"done", "A task is done."}, {"error", "A session reported an error."}, {"error", ""},
	} {
		row.Status = &Status{State: step.state, Title: "private", Message: "private"}
		rows := []Summary{row, {Source: "gtach", ID: "0123456789", Status: row.Status}, {Source: "zoxot", ID: "/private", Status: row.Status}}
		events := tracker.changes(rows, nil, nil)
		if step.want == "" {
			if len(events) != 0 {
				t.Fatalf("unexpected event for %s", step.state)
			}
		} else if len(events) != 1 || events[0] != (pushEvent{row.ID, step.want, row.Updated}) {
			t.Fatalf("wrong alert for %s", step.state)
		}
	}
}

func TestPushFinishedAndRevoke(t *testing.T) {
	t.Setenv("ZOXOT_HISTORY", "24h")
	s := pushServer(t)
	now := time.Now()
	key := pushKey{"phone", strings.Repeat("ab", 32)}
	s.push.update(key, testPushComputer, false, true, now.Add(-5*time.Second))
	for id, ended := range map[string]time.Time{"0123456789": now.Add(-10 * time.Second), "1234567890": now} {
		if err := saveFinished(s.Sessions.Dir, SessionInfo{ID: id, Command: "private", Dir: "/private"}, ended, nil, "private"); err != nil {
			t.Fatal(err)
		}
	}
	var tracker pushTracker
	queue := make(chan pushDelivery, 4)
	s.scanPush(&tracker, queue)
	s.scanPush(&tracker, queue)
	if len(queue) != 1 {
		t.Fatalf("wanted only the new result once, got %d", len(queue))
	}
	d := <-queue
	if d.event.session != "1234567890" || d.event.message != "A session finished." {
		t.Fatal("wrong finished event")
	}
	// Removing a pairing between polling and delivery must stop the alert.
	if _, err := s.Auth.state.Revoke("phone"); err != nil {
		t.Fatal(err)
	}
	s.deliverPush(t.Context(), nil, d)
	s.scanPush(&tracker, queue)
	if len(s.push.subs) != 0 {
		t.Fatal("revoked subscription kept")
	}
}

func TestPushRenewal(t *testing.T) {
	s := pushServer(t)
	key := pushKey{"phone", strings.Repeat("ab", 32)}
	now := time.Now()
	s.push.update(key, testPushComputer, false, true, now)
	old := s.push.subs[key]
	s.push.update(key, testPushComputer, false, true, now.Add(time.Hour))
	s.push.remove(old)
	active, err := s.push.active(s.Auth, now.Add(pushTTL))
	if err != nil || len(active) != 1 || active[0].since != now {
		t.Fatal("lost a renewal or reset the event cutoff")
	}
	active, err = s.push.active(s.Auth, now.Add(pushTTL+time.Hour))
	if err != nil || len(active) != 0 || len(s.push.subs) != 0 {
		t.Fatal("expired subscription kept")
	}
}

type pushRoundTrip func(*http.Request) (*http.Response, error)

func (f pushRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func (pushRoundTrip) CloseIdleConnections() {}

func TestPushAPNS(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "test.p8")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	provider := newAPNS(path, "0123456789", "ABCDEFGHIJ")
	if provider == nil || newAPNS(path, "", "ABCDEFGHIJ") != nil {
		t.Fatal("APNs configuration")
	}
	now := time.Now()
	auth, err := provider.authorization(now)
	parts := strings.Split(strings.TrimPrefix(auth, "bearer "), ".")
	if err != nil || len(parts) != 3 {
		t.Fatal("invalid JWT")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err != nil || len(sig) != 64 || !ecdsa.Verify(&key.PublicKey, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("invalid ES256 signature")
	}
	s := pushServer(t)
	k := pushKey{"phone", strings.Repeat("ab", 32)}
	for _, tc := range []struct {
		sandbox bool
		host    string
		status  int
		reason  string
		remove  bool
	}{
		{false, "api.push.apple.com", 200, "", false},
		{true, "api.sandbox.push.apple.com", 503, "ServiceUnavailable", false},
		{false, "api.push.apple.com", 400, "BadTopic", false},
		{true, "api.sandbox.push.apple.com", 400, "BadDeviceToken", true},
		{false, "api.push.apple.com", 410, "Unregistered", true},
	} {
		called := false
		provider.transport = pushRoundTrip(func(r *http.Request) (*http.Response, error) {
			called = true
			defer r.Body.Close()
			if r.Method != "POST" || r.URL.Scheme != "https" || r.URL.Host != tc.host || r.URL.Path != "/3/device/"+k.token || r.Header.Get("Authorization") != auth || r.Header.Get("apns-topic") != "com.zoxobit.zoxot" || r.Header.Get("apns-push-type") != "alert" {
				t.Fatal("wrong APNs request")
			}
			var got map[string]any
			want := map[string]any{"computer": testPushComputer, "session": "1234567890", "aps": map[string]any{
				"alert": map[string]any{"title": "Zoxot", "body": "A session finished."}, "sound": "default",
			}}
			if err := json.NewDecoder(r.Body).Decode(&got); err != nil || !reflect.DeepEqual(got, want) {
				t.Fatal("unexpected APNs payload")
			}
			response := `{"reason":"` + tc.reason + `"}`
			return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(response))}, nil
		})
		s.push.update(k, testPushComputer, tc.sandbox, true, now.Add(-time.Second))
		s.deliverPush(t.Context(), provider, pushDelivery{s.push.subs[k], pushEvent{"1234567890", "A session finished.", now}})
		if !called || (s.push.subs[k] == nil) != tc.remove {
			t.Fatalf("wrong handling of APNs status %d", tc.status)
		}
	}
	if refreshed, err := provider.authorization(now.Add(50 * time.Minute)); err != nil || refreshed == auth {
		t.Fatal("did not renew provider JWT")
	}
}
