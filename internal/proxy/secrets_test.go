package proxy_test

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/shahardalva/sentinel/internal/provider/openai"
	"github.com/shahardalva/sentinel/internal/proxy"
	"github.com/shahardalva/sentinel/internal/secrets"
)

// Fixtures are built at run time so no literal looks like a live key.
var (
	awsKey  = "AKIA" + "IOSFODNN7EXAMPLE"
	ghToken = "ghp" + "_" + strings.Repeat("aB3dE5fG7h", 4)
	pemKey  = "-----BEGIN " + `RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\nabc\n-----END RSA PRIVATE KEY-----`
)

func bodyWith(content string) string {
	return `{"model":"claude-sonnet-5-5","max_tokens":16,"messages":[{"role":"user","content":"` + content + `"}]}`
}

// counts is a RequestInfo.Secrets value: n of each named type.
func counts(t *testing.T, pairs ...any) (c [secrets.NumTypes]int) {
	t.Helper()
	for i := 0; i < len(pairs); i += 2 {
		j := slices.Index(secrets.Types(), pairs[i].(string))
		if j < 0 {
			t.Fatalf("unknown type %v", pairs[i])
		}
		c[j] = pairs[i+1].(int)
	}
	return c
}

// capturingUpstream answers 200 and keeps every body it receives, with its
// declared length.
type capturingUpstream struct {
	mu      sync.Mutex
	bodies  []string
	lengths []int64
}

func (c *capturingUpstream) serve(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		c.mu.Lock()
		c.bodies = append(c.bodies, string(b))
		c.lengths = append(c.lengths, r.ContentLength)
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
	if up.lengths[0] != int64(len(want)) {
		t.Errorf("upstream Content-Length %d, want %d", up.lengths[0], len(want))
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
	if line["level"] != "INFO" || line["model"] != "claude-sonnet-5-5" {
		t.Errorf("level %v, model %v; want INFO and the model", line["level"], line["model"])
	}
	info := rec.requests[0]
	if !info.Ran.Has(proxy.StageScan) || info.Secrets != counts(t, "aws_access_key_id", 1) || info.SecretsAction != proxy.SecretsActionRedact {
		t.Errorf("RequestInfo: ran %b, secrets %v, action %v", info.Ran, info.Secrets, info.SecretsAction)
	}
}

func TestSecrets_Block(t *testing.T) {
	up := &capturingUpstream{}
	rec := &fakeRecorder{}
	adm := proxy.NewAdmission(1)
	h, logs := newGateway(t, up.serve(t).URL, proxy.Options{Secrets: proxy.SecretsBlock, Recorder: rec, Admission: adm})
	resp := post(h, bodyWith(awsKey+" and "+ghToken+" and "+awsKey+` and\n`+pemKey))
	if resp.Code != http.StatusBadRequest || errorType(t, resp) != "invalid_request_error" {
		t.Fatalf("status %d, body %s; want a 400 invalid_request_error", resp.Code, resp.Body)
	}
	msg := resp.Body.String()
	if !strings.Contains(msg, "aws_access_key_id, github_token, private_key") || strings.Count(msg, "aws_access_key_id") != 1 ||
		strings.Contains(msg, awsKey) || strings.Contains(msg, "MIIE") {
		t.Errorf("error body %s: want the types once each, never a value", msg)
	}
	if n := len(up.got()); n != 0 {
		t.Errorf("upstream got %d requests, want none", n)
	}
	if adm.InUse() != 0 {
		t.Error("a blocked request still holds its slot")
	}
	if strings.Contains(logs.String(), awsKey) || strings.Contains(logs.String(), "MIIE") {
		t.Error("the log holds a credential")
	}
	line := logLine(t, logs)
	if line["status"] != 400.0 || line["phase"] != "scan" || line["secrets_action"] != "block" || line["secrets"] != 4.0 || line["level"] != "WARN" {
		t.Errorf("log: %v", line)
	}
	info := rec.requests[0]
	if info.Phase != proxy.PhaseScan || !info.Failed || info.SecretsAction != proxy.SecretsActionBlock ||
		info.Secrets != counts(t, "aws_access_key_id", 2, "github_token", 1, "private_key", 1) || info.Ran.Has(proxy.StageUpstreamTTFB) {
		t.Errorf("RequestInfo: %+v", info)
	}
}

// A key sent as the model reaches neither the upstream nor the log, in
// either mode.
func TestSecrets_KeyAsModel(t *testing.T) {
	openaiKey := "sk-proj" + "-" + strings.Repeat("aB3dE5fG7h", 5)
	plain := `{"model":"` + openaiKey + `","max_tokens":16,"messages":[]}`
	// Escaped, the body scan can't see it; the decoded model is scanned too.
	escaped := `{"model":"\u0073` + openaiKey[1:] + `","max_tokens":16,"messages":[]}`
	for _, mode := range []proxy.SecretsMode{proxy.SecretsRedact, proxy.SecretsBlock, proxy.SecretsOff} {
		for _, b := range []string{plain, escaped} {
			up := &capturingUpstream{}
			h, logs := newGateway(t, up.serve(t).URL, proxy.Options{Secrets: mode})
			post(h, b)
			if strings.Contains(logs.String(), openaiKey[1:]) {
				t.Errorf("%v, %s: the key reached the log: %s", mode, b, logs)
			}
			if b == plain && mode != proxy.SecretsOff && slices.ContainsFunc(up.got(), func(s string) bool { return strings.Contains(s, openaiKey) }) {
				t.Errorf("%v: the key reached the upstream", mode)
			}
			if m := logLine(t, logs)["model"]; m != "[REDACTED:openai_api_key]" {
				t.Errorf("%v, %s: logged model %v, want the redacted value", mode, b, m)
			}
		}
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
	if info := rec.requests[0]; info.Ran.Has(proxy.StageScan) || info.SecretsAction != proxy.SecretsActionNone {
		t.Errorf("RequestInfo with scanning off: %+v", info)
	}
}

func TestSecrets_CleanBodyUnchanged(t *testing.T) {
	for _, mode := range []proxy.SecretsMode{proxy.SecretsRedact, proxy.SecretsBlock} {
		up := &capturingUpstream{}
		rec := &fakeRecorder{}
		h, logs := newGateway(t, up.serve(t).URL, proxy.Options{Secrets: mode, Recorder: rec})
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
		if info := rec.requests[0]; info.SecretsAction != proxy.SecretsActionNone || info.Secrets != counts(t) {
			t.Errorf("%v: RequestInfo for a clean body: %+v", mode, info)
		}
	}
}

// The OpenAI route redacts too, after escapes, and sends the new length.
func TestSecrets_OpenAIRoute(t *testing.T) {
	up := &capturingUpstream{}
	srv := up.serve(t)
	p, err := openai.New(openai.Config{APIKey: upstreamKey, BaseURL: srv.URL + "/v1"})
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	mux := http.NewServeMux()
	mux.Handle("POST /v1/chat/completions", proxy.RequireKey([]string{gatewayKey}, p, logger, proxy.NewHandler(p, logger, proxy.Options{})))
	b := `{"model":"gpt-5","messages":[{"role":"user","content":"caf\u00e9\n` + awsKey + `\t` + ghToken + `"}]}`
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+gatewayKey)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	want := `{"model":"gpt-5","messages":[{"role":"user","content":"caf\u00e9\n[REDACTED:aws_access_key_id]\t[REDACTED:github_token]"}]}`
	got := up.got()
	if len(got) != 1 || got[0] != want || !json.Valid([]byte(got[0])) || up.lengths[0] != int64(len(want)) {
		t.Errorf("upstream got %q (length %v), want %q", got, up.lengths, want)
	}
}

// Past maxSecretFindings a body is blocked even in redact mode, and the
// scan stops there: secrets logs 1001 however many the body holds.
func TestSecrets_TooManyAreBlocked(t *testing.T) {
	for n, want := range map[int]struct {
		status int
		logged float64
		err    string
	}{
		1000:  {http.StatusOK, 1000, ""},
		1001:  {http.StatusBadRequest, 1001, "more than 1000"},
		20000: {http.StatusBadRequest, 1001, "more than 1000"},
	} {
		up := &capturingUpstream{}
		h, logs := newGateway(t, up.serve(t).URL, proxy.Options{MaxBodyBytes: 1 << 20})
		resp := post(h, bodyWith(strings.Repeat(awsKey+" ", n)))
		line := logLine(t, logs)
		if resp.Code != want.status || line["secrets"] != want.logged {
			t.Errorf("%d keys: status %d, logged %v; want %d, %v", n, resp.Code, line["secrets"], want.status, want.logged)
		}
		if e, _ := line["error"].(string); !strings.Contains(e, want.err) || (want.err == "") != (e == "") {
			t.Errorf("%d keys: error %q, want one holding %q", n, e, want.err)
		}
	}
}

// A redacted body can be longer than the original; past the limit it is
// answered 413 here rather than by the upstream.
func TestSecrets_RedactedBodyOverLimit(t *testing.T) {
	b := bodyWith(strings.Repeat(awsKey+" ", 10))
	up := &capturingUpstream{}
	h, logs := newGateway(t, up.serve(t).URL, proxy.Options{MaxBodyBytes: int64(len(b))})
	resp := post(h, b)
	if resp.Code != http.StatusRequestEntityTooLarge || errorType(t, resp) != "request_too_large" {
		t.Errorf("status %d: %s; want 413 request_too_large", resp.Code, resp.Body)
	}
	if len(up.got()) != 0 {
		t.Error("forwarded a body over the limit")
	}
	if line := logLine(t, logs); line["phase"] != "scan" || line["secrets_action"] != "redact" {
		t.Errorf("log: %v", line)
	}
}

// The scan runs inside the concurrency cap: a request shed at admission
// is never scanned, and logs no model it didn't scan.
func TestSecrets_ScanAfterAdmission(t *testing.T) {
	adm := proxy.NewAdmission(1)
	adm.TryAcquire()
	defer adm.Release()
	rec := &fakeRecorder{}
	h, logs := newGateway(t, unusedUpstream, proxy.Options{Admission: adm, Recorder: rec})
	if resp := post(h, `{"model":"`+awsKey+`"}`); resp.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", resp.Code)
	}
	if rec.requests[0].Ran.Has(proxy.StageScan) || strings.Contains(logs.String(), awsKey) {
		t.Errorf("shed request scanned or logged its body: %+v %s", rec.requests[0], logs)
	}
}

func TestSecretsStrings(t *testing.T) {
	for m, want := range map[proxy.SecretsMode]string{proxy.SecretsRedact: "redact", proxy.SecretsOff: "off", proxy.SecretsBlock: "block", 9: "unknown"} {
		if got := m.String(); got != want {
			t.Errorf("mode %d.String() = %q, want %q", m, got, want)
		}
	}
	for a, want := range map[proxy.SecretsAction]string{proxy.SecretsActionNone: "none", proxy.SecretsActionRedact: "redact", proxy.SecretsActionBlock: "block", 9: "unknown"} {
		if got := a.String(); got != want {
			t.Errorf("action %d.String() = %q, want %q", a, got, want)
		}
	}
}
