package main

import (
	"net/http"
	"strings"
	"testing"
)

// SENTINEL_SECRETS_MODE reaches the handlers: in block mode a body with a
// credential is answered 400 before the (unreachable) upstream is tried;
// redacting, the same request goes on and fails upstream with 502.
func TestServe_SecretsModeReachesHandlers(t *testing.T) {
	key := "AKIA" + "IOSFODNN7EXAMPLE"
	body := `{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"` + key + `"}]}`
	for mode, want := range map[string]int{"block": http.StatusBadRequest, "redact": http.StatusBadGateway} {
		r := startServe(t, map[string]string{"SENTINEL_SECRETS_MODE": mode})
		req, _ := http.NewRequest(http.MethodPost, "http://"+r.api+"/v1/messages", strings.NewReader(body))
		req.Header.Set("X-Api-Key", "client-key")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s: status %d, want %d", mode, resp.StatusCode, want)
		}
		var logged bool
		for _, line := range r.logs.lines(t) {
			if line["msg"] == "request body credential scan" && line["mode"] == mode {
				logged = true
			}
		}
		if !logged {
			t.Errorf("%s: no startup line with the mode", mode)
		}
	}
}
