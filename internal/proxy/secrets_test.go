package proxy_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/shahardalva/sentinel/internal/proxy"
)

// awsKey is built at run time so no literal looks like a live key.
var awsKey = "AKIA" + "IOSFODNN7EXAMPLE"

func bodyWith(content string) string {
	return `{"model":"claude-sonnet-5-5","max_tokens":16,"messages":[{"role":"user","content":"` + content + `"}]}`
}

// capturingUpstream answers 200 and keeps every body it receives.
type capturingUpstream struct {
	mu     sync.Mutex
	bodies []string
}

func (c *capturingUpstream) serve(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.bodies = append(c.bodies, string(b))
		c.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"type":"message"}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (c *capturingUpstream) got() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.bodies...)
}

func TestSecrets_RedactByDefault(t *testing.T) {
	up := &capturingUpstream{}
	rec := &fakeRecorder{}
	h, logs := newGateway(t, up.serve(t).URL, proxy.Options{Recorder: rec})
	resp := post(h, bodyWith("my key is "+awsKey))
	if resp.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", resp.Code)
	}
	bodies := up.got()
	want := bodyWith("my key is [REDACTED:aws_access_key_id]")
	if len(bodies) != 1 || bodies[0] != want {
		t.Fatalf("upstream got %q, want %q", bodies, want)
	}
	if !json.Valid([]byte(bodies[0])) {
		t.Error("redacted body is not valid JSON")
	}
	if strings.Contains(logs.String(), awsKey) {
		t.Error("the log holds the key")
	}
	line := logLine(t, logs)
	if line["secrets"] != 1.0 || line["secret_types"] != "aws_access_key_id" || line["secrets_action"] != "redact" {
		t.Errorf("log secrets fields: %v %v %v", line["secrets"], line["secret_types"], line["secrets_action"])
	}
	if _, ok := line["scan_us"]; !ok {
		t.Error("log has no scan_us")
	}
	if line["level"] != "INFO" {
		t.Errorf("level %v, want INFO", line["level"])
	}
	info := rec.requests[0]
	if !info.Ran.Has(proxy.StageScan) || len(info.Secrets) != 1 || info.Secrets[0].Type != "aws_access_key_id" || info.SecretsAction != proxy.SecretsRedact {
		t.Errorf("RequestInfo: ran %b, secrets %+v, action %v", info.Ran, info.Secrets, info.SecretsAction)
	}
}

func TestSecrets_Block(t *testing.T) {
	up := &capturingUpstream{}
	rec := &fakeRecorder{}
	adm := proxy.NewAdmission(1)
	h, logs := newGateway(t, up.serve(t).URL, proxy.Options{Secrets: proxy.SecretsBlock, Recorder: rec, Admission: adm})
	ghToken := "ghp" + "_" + strings.Repeat("aB3dE5fG7h", 4)
	resp := post(h, bodyWith(awsKey+" and "+ghToken+" and "+awsKey))
	if resp.Code != http.StatusBadRequest || errorType(t, resp) != "invalid_request_error" {
		t.Fatalf("status %d, body %s; want a 400 invalid_request_error", resp.Code, resp.Body)
	}
	if msg := resp.Body.String(); !strings.Contains(msg, "aws_access_key_id, github_token") || strings.Count(msg, "aws_access_key_id") != 1 || strings.Contains(msg, awsKey) {
		t.Errorf("error body %s: want the types once each, never the key", msg)
	}
	if n := len(up.got()); n != 0 {
		t.Errorf("upstream got %d requests, want none", n)
	}
	if adm.InUse() != 0 {
		t.Error("a blocked request still holds a slot")
	}
	if strings.Contains(logs.String(), awsKey) {
		t.Error("the log holds the key")
	}
	line := logLine(t, logs)
	if line["status"] != 400.0 || line["phase"] != "scan" || line["secrets_action"] != "block" || line["secrets"] != 3.0 || line["level"] != "WARN" {
		t.Errorf("log: %v", line)
	}
	info := rec.requests[0]
	if info.Phase != proxy.PhaseScan || !info.Failed || info.SecretsAction != proxy.SecretsBlock || len(info.Secrets) != 3 || info.Ran.Has(proxy.StageUpstreamTTFB) {
		t.Errorf("RequestInfo: %+v", info)
	}
}

func TestSecrets_Off(t *testing.T) {
	up := &capturingUpstream{}
	rec := &fakeRecorder{}
	h, logs := newGateway(t, up.serve(t).URL, proxy.Options{Secrets: proxy.SecretsOff, Recorder: rec})
	b := bodyWith("my key is " + awsKey)
	if resp := post(h, b); resp.Code != http.StatusOK {
		t.Fatalf("status %d", resp.Code)
	}
	if got := up.got(); len(got) != 1 || got[0] != b {
		t.Errorf("upstream got %q, want the body unchanged", got)
	}
	line := logLine(t, logs)
	for _, k := range []string{"scan_us", "secrets", "secrets_action"} {
		if _, ok := line[k]; ok {
			t.Errorf("log has %s with scanning off", k)
		}
	}
	if info := rec.requests[0]; info.Ran.Has(proxy.StageScan) || info.Secrets != nil {
		t.Errorf("RequestInfo with scanning off: %+v", info)
	}
}

func TestSecrets_CleanBodyUnchanged(t *testing.T) {
	for _, mode := range []proxy.SecretsMode{proxy.SecretsRedact, proxy.SecretsBlock} {
		up := &capturingUpstream{}
		h, logs := newGateway(t, up.serve(t).URL, proxy.Options{Secrets: mode})
		b := bodyWith(`sk-project plan\n\"AKIA\" is how AWS key IDs start`)
		if resp := post(h, b); resp.Code != http.StatusOK {
			t.Fatalf("%v: status %d", mode, resp.Code)
		}
		if got := up.got(); len(got) != 1 || got[0] != b {
			t.Errorf("%v: upstream got %q, want the body byte for byte", mode, got)
		}
		line := logLine(t, logs)
		if _, ok := line["secrets"]; ok {
			t.Errorf("%v: log has secrets for a clean body", mode)
		}
		if _, ok := line["scan_us"]; !ok {
			t.Errorf("%v: log has no scan_us", mode)
		}
	}
}

func TestSecretsMode_String(t *testing.T) {
	for m, want := range map[proxy.SecretsMode]string{proxy.SecretsRedact: "redact", proxy.SecretsOff: "off", proxy.SecretsBlock: "block", 9: "unknown"} {
		if got := m.String(); got != want {
			t.Errorf("%d.String() = %q, want %q", m, got, want)
		}
	}
}
