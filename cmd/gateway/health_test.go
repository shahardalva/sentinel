package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// probe is a GET (or HEAD) on the metrics listener that returns the status
// and the Cache-Control header.
func probe(t *testing.T, method, url string) (int, string, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("Cache-Control"), string(body)
}

func TestServe_HealthEndpoints(t *testing.T) {
	r := startServe(t, nil)
	for _, path := range []string{"/livez", "/readyz"} {
		code, cc, body := probe(t, http.MethodGet, "http://"+r.metrics+path)
		if code != http.StatusOK || body != "ok\n" {
			t.Errorf("GET %s: %d %q, want 200 \"ok\\n\"", path, code, body)
		}
		if cc != "no-store" {
			t.Errorf("GET %s Cache-Control %q, want no-store", path, cc)
		}
		if code, _, _ := probe(t, http.MethodHead, "http://"+r.metrics+path); code != http.StatusOK {
			t.Errorf("HEAD %s: %d, want 200", path, code)
		}
		if code, _, _ := probe(t, http.MethodPost, "http://"+r.metrics+path); code != http.StatusMethodNotAllowed {
			t.Errorf("POST %s: %d, want 405", path, code)
		}
		// Never on the API port.
		if code, _, _ := probe(t, http.MethodGet, "http://"+r.api+path); code != http.StatusNotFound {
			t.Errorf("GET %s on the API port: %d, want 404", path, code)
		}
	}
}

// The metrics listener is up before the API's; until the API listens, the
// pod must not get traffic.
func TestServe_NotReadyUntilAPIListens(t *testing.T) {
	// A cleanup, not a defer: it runs after startServe's, once serve has
	// returned and can no longer read listenAPI.
	prevListen := listenAPI
	t.Cleanup(func() { listenAPI = prevListen })
	binding, release, quit := make(chan struct{}), make(chan struct{}), make(chan struct{})
	listenAPI = func(network, addr string) (net.Listener, error) {
		close(binding)
		// quit frees serve if the test fails before release.
		select {
		case <-release:
		case <-quit:
			return nil, errors.New("test ended")
		}
		return net.Listen(network, addr)
	}
	cfg, err := loadConfig(env(map[string]string{
		"ANTHROPIC_API_KEY":     "sk",
		"SENTINEL_API_KEYS":     "k",
		"SENTINEL_ADDR":         "127.0.0.1:0",
		"SENTINEL_METRICS_ADDR": "127.0.0.1:0",
	}))
	if err != nil {
		t.Fatal(err)
	}
	logs := &syncBuffer{}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, slog.New(slog.NewJSONHandler(logs, nil)), cfg) }()
	defer func() {
		stop()
		close(quit)
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("serve did not return")
		}
	}()

	wait(t, binding, 5*time.Second, "the API bind")
	var metricsAddr string
	for _, line := range logs.lines(t) {
		if line["msg"] == "metrics listening" {
			metricsAddr, _ = line["addr"].(string)
		}
	}
	if metricsAddr == "" {
		t.Fatal("metrics listener not up before the API bind")
	}
	if code, cc, body := probe(t, http.MethodGet, "http://"+metricsAddr+"/readyz"); code != http.StatusServiceUnavailable || body != "not ready\n" || cc != "no-store" {
		t.Errorf("readyz before the API listens: %d %q (Cache-Control %q), want 503 \"not ready\\n\" no-store", code, body, cc)
	}
	if code, _, _ := probe(t, http.MethodGet, "http://"+metricsAddr+"/livez"); code != http.StatusOK {
		t.Errorf("livez before the API listens: %d, want 200", code)
	}

	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for {
		code, _, _ := probe(t, http.MethodGet, "http://"+metricsAddr+"/readyz")
		if code == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("readyz after the API listens: %d, want 200", code)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// From the start of shutdown, readyz answers 503 while the API drains, so
// the pod leaves the Service's endpoints; livez stays 200, so the kubelet
// doesn't restart a pod that is only draining.
func TestServe_NotReadyWhileDraining(t *testing.T) {
	reached, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		once.Do(func() { close(reached) })
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer upstream.Close()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()

	r := startServe(t, map[string]string{"ANTHROPIC_BASE_URL": upstream.URL})
	if code, _, _ := probe(t, http.MethodGet, "http://"+r.metrics+"/readyz"); code != http.StatusOK {
		t.Fatalf("readyz while serving: %d, want 200", code)
	}

	inFlight := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodPost, "http://"+r.api+"/v1/messages", strings.NewReader(`{"model":"m"}`))
		req.Header.Set("X-Api-Key", "client-key")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			inFlight <- 0
			return
		}
		resp.Body.Close()
		inFlight <- resp.StatusCode
	}()
	wait(t, reached, 5*time.Second, "the request to reach upstream")

	r.stop()
	deadline := time.Now().Add(5 * time.Second)
	for {
		code, _, _ := probe(t, http.MethodGet, "http://"+r.metrics+"/readyz")
		if code == http.StatusServiceUnavailable {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("readyz while draining: %d, want 503", code)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if code, _, _ := probe(t, http.MethodGet, "http://"+r.metrics+"/livez"); code != http.StatusOK {
		t.Errorf("livez while draining: %d, want 200", code)
	}
	select {
	case err := <-r.done:
		r.done <- err // for the cleanup
		t.Fatalf("serve returned (%v) with a request still in flight", err)
	default:
	}

	close(release)
	if code := wait(t, inFlight, 5*time.Second, "the in-flight response"); code != http.StatusOK {
		t.Errorf("request in flight at shutdown: %d, want 200", code)
	}
}

// When the API server fails, /readyz answers 503 at once, not after the
// admin API and the key refresh have stopped, which can take seconds.
func TestServe_NotReadyAfterAPIServeFails(t *testing.T) {
	f := newFakeStore()
	inAdmin, releaseAdmin := make(chan struct{}), make(chan struct{})
	var adminOnce sync.Once
	f.createTenant = func(context.Context) {
		adminOnce.Do(func() { close(inAdmin) })
		<-releaseAdmin
	}
	defer func() {
		select {
		case <-releaseAdmin:
		default:
			close(releaseAdmin)
		}
	}()
	useStore(t, f, nil)

	// A cleanup, not a defer: it runs after startServe's, once serve has
	// returned and can no longer read listenAPI.
	prevListen := listenAPI
	t.Cleanup(func() { listenAPI = prevListen })
	apiLn := make(chan net.Listener, 1)
	listenAPI = func(network, addr string) (net.Listener, error) {
		ln, err := net.Listen(network, addr)
		if err == nil {
			apiLn <- ln
		}
		return ln, err
	}

	r := startServe(t, dbVars(t, "postgres://fake"))
	if code, _, _ := probe(t, http.MethodGet, "http://"+r.metrics+"/readyz"); code != http.StatusOK {
		t.Fatalf("readyz while serving: %d, want 200", code)
	}

	// An admin change held in flight keeps serve in its deferred admin
	// shutdown after the API fails.
	go func() {
		req, _ := http.NewRequest(http.MethodPost, "http://"+r.admin+"/admin/tenants", strings.NewReader(`{"name":"acme"}`))
		req.Header.Set("Authorization", "Bearer "+testToken)
		req.Header.Set("Content-Type", "application/json")
		if resp, err := http.DefaultClient.Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	wait(t, inAdmin, 5*time.Second, "the admin call")

	// Closing the listener under Serve makes Accept fail for good, as any
	// non-temporary Accept error would. (EMFILE is temporary on Linux:
	// Serve retries it forever and the gateway stays ready.)
	(<-apiLn).Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		code, _, _ := probe(t, http.MethodGet, "http://"+r.metrics+"/readyz")
		if code == http.StatusServiceUnavailable {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("readyz after the API server failed: %d, want 503", code)
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case err := <-r.done:
		r.done <- err // for the cleanup
		t.Fatalf("serve returned (%v) before the admin call ended; the check above proved nothing", err)
	default:
	}

	close(releaseAdmin)
	if err := wait(t, r.done, 15*time.Second, "serve to return"); err == nil {
		t.Error("serve = nil after the API server failed, want its error")
	}
	r.done <- nil // for the cleanup
}
