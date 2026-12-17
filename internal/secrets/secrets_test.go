package secrets

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// Fixtures are built at run time, so no literal in the repository looks
// like a live credential to a secret scanner (GitHub push protection).
var (
	awsKey       = "AKIA" + "IOSFODNN7EXAMPLE"
	awsTempKey   = "ASIA" + "IOSFODNN7EXAMPLE"
	githubPAT    = "ghp" + "_" + strings.Repeat("a1B2", 9)
	githubFine   = "github" + "_pat_" + strings.Repeat("Ab3", 20) + "_" + strings.Repeat("Xy9", 10)
	anthropicKey = "sk-ant" + "-api03-" + strings.Repeat("aB3_-", 18)
	openaiKey    = "sk-proj" + "-" + strings.Repeat("Zq7_", 12)
	slackToken   = "xoxb" + "-1234567890-0987654321-" + strings.Repeat("aZ", 12)
	stripeKey    = "sk_live" + "_" + strings.Repeat("4eC39HqLyjWDarjtT1zdp7dc", 1)
	sentinelKey  = "snl" + "_" + strings.Repeat("Ab-_", 10) + "xyz"
	pemKey       = "-----BEGIN " + "RSA PRIVATE KEY-----\\nMIIEowIBAAKCAQEA" + strings.Repeat("q", 40) + "\\n" + strings.Repeat("Z", 40) + "\\n-----END RSA PRIVATE KEY-----"
)

// body is a Messages API request whose user text is content, already
// escaped for a JSON string.
func body(content string) []byte {
	return []byte(`{"model":"m","max_tokens":16,"messages":[{"role":"user","content":"` + content + `"}]}`)
}

func TestScan_EachRecognizer(t *testing.T) {
	tests := []struct {
		typ, secret string
	}{
		{"aws_access_key_id", awsKey},
		{"aws_access_key_id", awsTempKey},
		{"github_token", githubPAT},
		{"github_token", githubFine},
		{"anthropic_api_key", anthropicKey},
		{"openai_api_key", openaiKey},
		{"slack_token", slackToken},
		{"stripe_secret_key", stripeKey},
		{"sentinel_api_key", sentinelKey},
		{"private_key", pemKey},
	}
	for _, tt := range tests {
		// In running text, at the start of the string, at its end, and
		// right after a JSON escape: a secret on a line of its own.
		for _, content := range []string{
			"my key is " + tt.secret + " ok",
			tt.secret + " first",
			"last " + tt.secret,
			`line one\n` + tt.secret + `\tafter`,
		} {
			b := body(content)
			got := Scan(b)
			if len(got) != 1 {
				t.Errorf("%s in %q: %d findings %+v, want 1", tt.typ, content, len(got), got)
				continue
			}
			f := got[0]
			if f.Type != tt.typ {
				t.Errorf("%q: type %q, want %q", content, f.Type, tt.typ)
			}
			if string(b[f.Start:f.End]) != tt.secret {
				t.Errorf("%s in %q: found %q, want the whole secret", tt.typ, content, b[f.Start:f.End])
			}
		}
	}
}

func TestScan_NotSecrets(t *testing.T) {
	for _, content := range []string{
		"",
		"just a normal question about AWS and GitHub",
		"AKIA" + "IOSFODNN7EXAMPL",            // 15 characters after the prefix
		"AKIA" + "IOSFODNN7EXAMPLEX",          // 17: part of something longer
		"akia" + "iosfodnn7example",           // lower case
		"xAKIA" + "IOSFODNN7EXAMPLE",          // inside a word
		"ghp" + "_" + strings.Repeat("a", 35), // too short
		"sk-ant" + "-short",
		"sk-project-plan is due",
		"sk_test" + "_" + strings.Repeat("a", 24), // Stripe test keys are not secrets
		"snl" + "_" + strings.Repeat("a", 42),     // one character short
		"snl" + "_" + strings.Repeat("a", 44),     // one too many
		"xoxb" + "-short",
		"-----BEGIN " + "PUBLIC KEY-----\\nMIIB\\n-----END PUBLIC KEY-----",
		// A BEGIN line with no END: not a whole key, left alone.
		"-----BEGIN " + "RSA PRIVATE KEY-----\\nMIIEowIBAAKCAQEA",
	} {
		if got := Scan(body(content)); len(got) != 0 {
			t.Errorf("%q: findings %+v, want none", content, got)
		}
	}
}

func TestScan_SeveralInOrder(t *testing.T) {
	b := body(githubPAT + " and " + awsKey + ` and\n` + stripeKey)
	got := Scan(b)
	var types []string
	for i, f := range got {
		types = append(types, f.Type)
		if i > 0 && f.Start < got[i-1].End {
			t.Errorf("findings overlap or are out of order: %+v", got)
		}
	}
	want := []string{"github_token", "aws_access_key_id", "stripe_secret_key"}
	if !slices.Equal(types, want) {
		t.Errorf("types %v, want %v", types, want)
	}
}

// A secret inside a private key block is reported once, as the key.
func TestScan_OverlapKeepsTheOuter(t *testing.T) {
	inner := "-----BEGIN " + "PRIVATE KEY-----\\n" + awsKey + "\\n-----END PRIVATE KEY-----"
	got := Scan(body(inner))
	if len(got) != 1 || got[0].Type != "private_key" {
		t.Fatalf("findings %+v, want one private_key", got)
	}
}

func TestRedact(t *testing.T) {
	all := []string{awsKey, githubPAT, githubFine, anthropicKey, openaiKey, slackToken, stripeKey, sentinelKey, pemKey}
	content := "keys: " + strings.Join(all, ` \n `) + " end"
	b := body(content)
	orig := bytes.Clone(b)
	fs := Scan(b)
	if len(fs) != len(all) {
		t.Fatalf("%d findings, want %d: %+v", len(fs), len(all), fs)
	}
	out := Redact(b, fs)

	if !bytes.Equal(b, orig) {
		t.Error("Redact changed its input")
	}
	if !json.Valid(out) {
		t.Fatalf("redacted body is not valid JSON: %s", out)
	}
	for _, s := range all {
		if bytes.Contains(out, []byte(s)) {
			t.Errorf("redacted body still holds %q", s)
		}
	}
	var req struct {
		Messages []struct{ Content string }
	}
	if err := json.Unmarshal(out, &req); err != nil {
		t.Fatal(err)
	}
	wantText := "keys: [REDACTED:aws_access_key_id] \n [REDACTED:github_token] \n [REDACTED:github_token] \n " +
		"[REDACTED:anthropic_api_key] \n [REDACTED:openai_api_key] \n [REDACTED:slack_token] \n " +
		"[REDACTED:stripe_secret_key] \n [REDACTED:sentinel_api_key] \n [REDACTED:private_key] end"
	if got := req.Messages[0].Content; got != wantText {
		t.Errorf("redacted text\n%q\nwant\n%q", got, wantText)
	}
	if !bytes.HasPrefix(out, []byte(`{"model":"m","max_tokens":16,`)) {
		t.Errorf("text around the secrets changed: %s", out)
	}
}

func TestRedact_NoFindings(t *testing.T) {
	b := body("nothing here")
	if out := Redact(b, nil); !bytes.Equal(out, b) {
		t.Errorf("Redact with no findings = %s, want the input", out)
	}
	if fs := Scan(b); fs != nil {
		t.Errorf("Scan = %+v, want nil", fs)
	}
}

// Types is the closed set metric labels may use: every finding's type is
// in it, it is sorted, and callers can't change it.
func TestTypes(t *testing.T) {
	types := Types()
	if !slices.IsSorted(types) || len(types) == 0 {
		t.Fatalf("Types() = %v, want a sorted, non-empty list", types)
	}
	types[0] = "changed"
	if Types()[0] == "changed" {
		t.Error("Types() returned the package's own slice")
	}
	all := []string{awsKey, githubPAT, anthropicKey, openaiKey, slackToken, stripeKey, sentinelKey, pemKey}
	for _, f := range Scan(body(strings.Join(all, " "))) {
		if !slices.Contains(Types(), f.Type) {
			t.Errorf("finding type %q not in Types()", f.Type)
		}
	}
}

// Two key blocks: the search for an END line is shared between
// candidates, and must move on past the first block's.
func TestScan_TwoPrivateKeys(t *testing.T) {
	other := strings.Replace(pemKey, "RSA", "EC", 2)
	b := body(pemKey + ` middle\n` + other)
	got := Scan(b)
	if len(got) != 2 {
		t.Fatalf("findings %+v, want two private_key", got)
	}
	if string(b[got[0].Start:got[0].End]) != pemKey || string(b[got[1].Start:got[1].End]) != other {
		t.Errorf("found %q and %q, want both whole blocks", b[got[0].Start:got[0].End], b[got[1].Start:got[1].End])
	}
}

// A block whose END is further than maxPrivateKey is not one key.
func TestScan_PrivateKeyTooLong(t *testing.T) {
	long := "-----BEGIN " + "PRIVATE KEY-----\\n" + strings.Repeat("A", maxPrivateKey+1) + "\\n-----END PRIVATE KEY-----"
	if got := Scan(body(long)); len(got) != 0 {
		t.Errorf("findings %+v for a block over the limit, want none", got)
	}
}

func TestScan_StripeRestrictedAndSlackUser(t *testing.T) {
	for _, tt := range []struct{ typ, secret string }{
		{"stripe_secret_key", "rk_live" + "_" + strings.Repeat("Q7", 12)},
		{"slack_token", "xoxp" + "-" + strings.Repeat("12345-", 4) + "abcdef"},
	} {
		got := Scan(body("x " + tt.secret + " y"))
		if len(got) != 1 || got[0].Type != tt.typ {
			t.Errorf("%q: findings %+v, want one %s", tt.secret, got, tt.typ)
		}
	}
}

// At offset 0 of the buffer itself, not only inside a JSON body, and the
// same secret twice: every occurrence counts.
func TestScan_EdgesAndRepeats(t *testing.T) {
	for _, s := range []string{githubPAT, awsKey, sentinelKey, pemKey} {
		if got := Scan([]byte(s)); len(got) != 1 || got[0].Start != 0 || got[0].End != len(s) {
			t.Errorf("%q alone: findings %+v, want one covering it all", s, got)
		}
		if got := Scan(body(s + " and again " + s)); len(got) != 2 {
			t.Errorf("%q twice: %d findings, want 2", s, len(got))
		}
	}
}
