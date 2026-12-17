package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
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
	defer func(f func(string, string) (net.Listener, error)) { listenAPI = f }(listenAPI)
	binding, release := make(chan struct{}), make(chan struct{})
	listenAPI = func(network, addr string) (net.Listener, error) {
		close(binding)
		<-release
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
	defer func() { stop(); <-done }()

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
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(reached)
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
		t.Fatalf("serve returned (%v) with a request still in flight", err)
	default:
	}

	close(release)
	if code := wait(t, inFlight, 5*time.Second, "the in-flight response"); code != http.StatusOK {
		t.Errorf("request in flight at shutdown: %d, want 200", code)
	}
}
