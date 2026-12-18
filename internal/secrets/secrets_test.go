package secrets

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/shahardalva/sentinel/internal/store"
)

// Fixtures are built at run time, so no literal in the repository looks
// like a live credential to a secret scanner (GitHub push protection).
// Shapes follow the real formats.

const mixed = "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xYz"

// alnum returns n mixed-case alphanumerics with digits.
func alnum(n int) string { return strings.Repeat(mixed, n/len(mixed)+1)[:n] }

func hexN(n int) string { return strings.Repeat("0123456789abcdef", n/16+1)[:n] }

var (
	awsSuffix = "IOSFODNN7EXAMPLE"
	awsKey    = "AKIA" + awsSuffix
	githubPAT = "ghp" + "_" + alnum(36)
	anthropic = "sk-ant" + "-api03-" + alnum(60) + "-" + alnum(20) + "_" + alnum(12) + "AA"
	openai    = "sk-proj" + "-" + alnum(74) + "T3Blbk" + "FJ" + alnum(74)
	slackBot  = "xoxb" + "-1234567890-0987654321-" + alnum(24)
	stripe    = "sk_live" + "_" + alnum(99)
	pemKey    = "-----BEGIN " + "RSA PRIVATE KEY-----\\nMIIEowIBAAKCAQEA" + alnum(40) + "\\n" + alnum(40) + "\\n-----END RSA PRIVATE KEY-----"
	pgpKey    = "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----\\n\\nlQOYBF" + alnum(60) + "\\n-----END PGP PRIVATE KEY BLOCK-----"
)

// sentinelKey is made the way internal/store makes client keys, so a
// change of format there breaks this test.
func sentinelKey(t testing.TB) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return store.KeyPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// fixtures has one real-shaped secret for every prefix a recognizer (or a
// matcher's own list) knows, with its type.
func fixtures(t testing.TB) map[string]struct{ typ, secret string } {
	f := map[string]struct{ typ, secret string }{}
	add := func(prefix, typ, secret string) { f[prefix] = struct{ typ, secret string }{typ, secret} }
	add("sk-ant-", "anthropic_api_key", anthropic)
	for _, p := range []string{"AKIA", "ASIA", "ABIA", "ACCA"} {
		add(p, "aws_access_key_id", p+awsSuffix)
	}
	for _, p := range []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"} {
		add(p, "github_token", p+alnum(36))
	}
	add("github_pat_", "github_token", "github"+"_pat_"+alnum(22)+"_"+alnum(59))
	// Listed here, not taken from openaiKinds: a kind dropped there must
	// fail a test.
	for _, p := range []string{"sk-proj-", "sk-svcacct-", "sk-admin-", "sk-None-"} {
		add(p, "openai_api_key", p+alnum(74)+"T3Blbk"+"FJ"+alnum(74))
	}
	add("sk-", "openai_api_key", "sk"+"-"+alnum(20)+"T3Blbk"+"FJ"+alnum(20)) // legacy, 48
	add("-----BEGIN ", "private_key", pemKey)
	add("snl_", "sentinel_api_key", sentinelKey(t))
	for _, p := range []string{"xoxa-", "xoxb-", "xoxo-", "xoxp-", "xoxr-", "xoxs-"} {
		add(p, "slack_token", p+"1234567890-0987654321-"+alnum(24))
	}
	add("xoxe-", "slack_token", "xoxe"+"-1-"+alnum(140))
	add("xoxe.xoxp-", "slack_token", "xoxe.xoxp"+"-1-"+alnum(140))
	add("xapp-", "slack_token", "xapp"+"-1-A0123456789-1234567890123-"+hexN(64))
	add("sk_live_", "stripe_secret_key", stripe)
	add("rk_live_", "stripe_secret_key", "rk_live"+"_"+alnum(99))
	return f
}

// body is a Messages API request whose user text is content, already
// escaped for a JSON string.
func body(content string) []byte {
	return []byte(`{"model":"m","max_tokens":16,"messages":[{"role":"user","content":"` + content + `"}]}`)
}

// Every prefix any recognizer or matcher lists has a fixture, so a new one
// can't go untested.
func TestFixturesCoverEveryPrefix(t *testing.T) {
	f := fixtures(t)
	var all []string
	for _, r := range recognizers {
		all = append(all, r.prefixes...)
	}
	all = append(all, openaiKinds...)
	all = append(all, slackPrefixes...)
	for _, p := range all {
		if _, ok := f[p]; !ok {
			t.Errorf("no fixture for prefix %q", p)
		}
	}
}

// Each secret is found whole, in running text, at either end of the
// string, and right after every kind of JSON escape; redacting it keeps
// the escape and the JSON intact.
func TestScan_EveryPrefixInEveryPosition(t *testing.T) {
	for prefix, fx := range fixtures(t) {
		for _, content := range []string{
			"my key is " + fx.secret + " ok",
			fx.secret + " first",
			"last " + fx.secret,
			`one\n` + fx.secret,
			`one\r` + fx.secret,
			`one\t` + fx.secret,
			`one\b` + fx.secret,
			`one\f` + fx.secret,
			"one\\u003c" + fx.secret + "\\u003e", // json.Marshal writes < as \u003c
			`say \"` + fx.secret + `\"`,
			`path\\` + fx.secret,
			`a\/` + fx.secret,
		} {
			b := body(content)
			got := Scan(b)
			if len(got) != 1 {
				t.Errorf("%s in %q: %d findings %+v, want 1", prefix, content, len(got), got)
				continue
			}
			if got[0].Type != fx.typ || string(b[got[0].Start:got[0].End]) != fx.secret {
				t.Errorf("%s in %q: found %s %q, want %s and the whole secret", prefix, content, got[0].Type, b[got[0].Start:got[0].End], fx.typ)
			}
			out := Redact(b, got)
			if !json.Valid(out) || bytes.Contains(out, []byte(fx.secret)) {
				t.Errorf("%s in %q: redacted %s", prefix, content, out)
			}
			want := strings.Replace(string(b), fx.secret, "[REDACTED:"+fx.typ+"]", 1)
			if string(out) != want {
				t.Errorf("%s in %q: redacted\n%s\nwant\n%s", prefix, content, out, want)
			}
		}
	}
}

func TestScan_NotSecrets(t *testing.T) {
	for _, content := range []string{
		"",
		"just a normal question about AWS and GitHub",
		"AKIA" + awsSuffix[:15],            // 15 characters
		"AKIA" + awsSuffix + "X",           // part of something longer
		"AKIA" + "IOSFODNN0EXAMPLE",        // 0 is not base32
		"akia" + "iosfodnn7example",        // lower case
		"xAKIA" + awsSuffix,                // inside a word
		"AKIA" + awsSuffix + "x",           // followed by a lower-case letter
		"AKIA" + awsSuffix + "9",           // or a digit outside base32
		"xoxb" + "-abcdefghijklmnopqrstuv", // no numeric segment
		`x\\nAKIA` + awsSuffix,             // \\ then n: a literal n, not an escape
		"ghp" + "_" + alnum(35),            // too short
		"ghp" + "_" + alnum(256),           // too long
		"github" + "_pat_" + alnum(21) + "_" + alnum(59),
		"sk-ant" + "-short",
		"sk-ant" + "-api03-" + alnum(31),
		"sk-project-plan is due",
		"sk-proj" + "-management-dashboard-for-the-whole-team-q3",
		"sk" + "-" + alnum(47), // legacy, one short
		"sk_test" + "_" + alnum(24),
		"snl" + "_" + alnum(42),
		"snl" + "_" + alnum(44),
		"love you xoxo-see-you-tomorrow",
		"xoxb" + "-short",
		"xoxb" + "-12-short",
		"sk_live" + "_" + alnum(19),
		"-----BEGIN " + "PUBLIC KEY-----\\nMIIB\\n-----END PUBLIC KEY-----",
		"-----BEGIN " + "RSA PRIVATE KEY-----\\nMIIEowIBAAKCAQEA", // no END
		"risk-free and ask-me-anything",
	} {
		if got := Scan(body(content)); len(got) != 0 {
			t.Errorf("%q: findings %+v, want none", content, got)
		}
	}
}

func TestScan_PGPKey(t *testing.T) {
	b := body(pgpKey)
	got := Scan(b)
	if len(got) != 1 || got[0].Type != "private_key" || string(b[got[0].Start:got[0].End]) != pgpKey {
		t.Errorf("findings %+v, want the whole PGP block", got)
	}
}

// A token never starts on an escape's letter: "\rk_live_..." is a
// carriage return and text, and redacting from the r would leave a lone
// backslash.
func TestScan_NeverStartsInsideAnEscape(t *testing.T) {
	b := []byte(`{"a":"x\rk_live_` + alnum(24) + `"}`)
	got := Scan(b)
	if out := Redact(b, got); !json.Valid(out) || len(got) != 0 {
		t.Errorf("findings %+v, redacted %s; want none", got, out)
	}
}

// A real token right after a failed prefix is still found.
func TestScan_TokenAfterAFailedPrefix(t *testing.T) {
	for _, tt := range []struct{ lead, secret string }{
		{"ghp" + "_", githubPAT},
		{"ghp" + "_", "github" + "_pat_" + alnum(22) + "_" + alnum(59)},
		{"sk_live" + "_", stripe},
		{"rk_live" + "_", stripe},
	} {
		b := body(tt.lead + tt.secret)
		got := Scan(b)
		if len(got) != 1 || string(b[got[0].Start:got[0].End]) != tt.secret {
			t.Errorf("%q then a token: findings %+v, want the token", tt.lead, got)
		}
	}
}

// Fine-grained GitHub tokens: a longer second part, and a hyphen after.
func TestScan_GitHubFineGrainedVariants(t *testing.T) {
	for _, secret := range []string{
		"github" + "_pat_" + alnum(22) + "_" + alnum(70),
	} {
		b := body(secret + "-suffix")
		got := Scan(b)
		if len(got) != 1 || string(b[got[0].Start:got[0].End]) != secret {
			t.Errorf("%q: findings %+v, want it whole", secret, got)
		}
	}
	b := body("github" + "_pat_" + alnum(22) + "_" + alnum(59) + "-")
	if got := Scan(b); len(got) != 1 {
		t.Errorf("token then '-': findings %+v, want 1", got)
	}
}

// A BEGIN in one JSON string and an END in another are not one key:
// redacting between them would break the JSON or remove its structure.
func TestScan_PrivateKeyNeverSpansStrings(t *testing.T) {
	for _, b := range []string{
		`{"a":{"b":"-----BEGIN ` + `PRIVATE KEY-----"},"c":"-----END PRIVATE KEY-----"}`,
		`{"a":"-----BEGIN ` + `PRIVATE KEY-----","c":"-----END PRIVATE KEY-----"}`,
	} {
		if got := Scan([]byte(b)); len(got) != 0 {
			t.Errorf("%s: findings %+v, want none", b, got)
		}
	}
}

// A BEGIN with no END of its own doesn't pair with the next block's END:
// the text between them is not a key.
func TestScan_UnmatchedBeginThenBlock(t *testing.T) {
	prose := "please keep this text"
	b := body("-----BEGIN " + `PRIVATE KEY-----\n` + prose + `\n` + pemKey)
	got := Scan(b)
	if len(got) != 1 || string(b[got[0].Start:got[0].End]) != pemKey {
		t.Fatalf("findings %+v, want only the whole second block", got)
	}
	if !bytes.Contains(Redact(b, got), []byte(prose)) {
		t.Error("prose before the real block was redacted")
	}
}

func TestScan_TwoPrivateKeys(t *testing.T) {
	other := strings.Replace(pemKey, "RSA", "EC", 2)
	b := body(pemKey + ` middle\n` + other)
	got := Scan(b)
	if len(got) != 2 || string(b[got[0].Start:got[0].End]) != pemKey || string(b[got[1].Start:got[1].End]) != other {
		t.Fatalf("findings %+v, want both whole blocks", got)
	}
}

func TestScan_PrivateKeySizeLimit(t *testing.T) {
	block := func(n int) string {
		return "-----BEGIN " + "PRIVATE KEY-----" + strings.Repeat("A", n) + "-----END PRIVATE KEY-----"
	}
	if got := Scan(body(block(maxPrivateKey))); len(got) != 1 {
		t.Errorf("block at the limit: findings %+v, want 1", got)
	}
	if got := Scan(body(block(maxPrivateKey + 1))); len(got) != 0 {
		t.Errorf("block over the limit: findings %+v, want none", got)
	}
}

// Overlapping matches merge: a Slack token whose tail runs into a key's
// BEGIN line must not leave the key in the clear.
func TestScan_OverlapsMerge(t *testing.T) {
	b := body("xoxb" + "-1234567890-" + pemKey)
	got := Scan(b)
	if len(got) != 1 || got[0].End != bytes.Index(b, []byte(pemKey))+len(pemKey) {
		t.Fatalf("findings %+v, want one covering the token and the key", got)
	}
	if out := Redact(b, got); bytes.Contains(out, []byte("MIIE")) || !json.Valid(out) {
		t.Errorf("redacted %s", out)
	}
	// A key inside a private key block is reported as the block.
	inner := body("-----BEGIN " + `PRIVATE KEY-----\n` + awsKey + `\n-----END PRIVATE KEY-----`)
	if got := Scan(inner); len(got) != 1 || got[0].Type != "private_key" {
		t.Errorf("findings %+v, want one private_key", got)
	}
}

// Each AWS prefix is its own pass: a key found in a later pass may come
// before one found in an earlier pass.
func TestScan_LaterPassFindsEarlierKey(t *testing.T) {
	b := body("ASIA" + awsSuffix + " then " + awsKey)
	if got := Scan(b); len(got) != 2 {
		t.Errorf("findings %+v, want both keys", got)
	}
}

func TestScan_SeveralInOrderAndRepeats(t *testing.T) {
	b := body(githubPAT + " and " + awsKey + ` and\n` + stripe + " " + awsKey)
	var types []string
	for _, f := range Scan(b) {
		types = append(types, f.Type)
	}
	want := []string{"github_token", "aws_access_key_id", "stripe_secret_key", "aws_access_key_id"}
	if !slices.Equal(types, want) {
		t.Errorf("types %v, want %v", types, want)
	}
	for _, s := range []string{githubPAT, awsKey, anthropic, pemKey} {
		if got := Scan([]byte(s)); len(got) != 1 || got[0].Start != 0 || got[0].End != len(s) {
			t.Errorf("%q alone: findings %+v, want one covering it all", s, got)
		}
	}
}

// Scan reads each byte a bounded number of times, whatever the body: a
// body of near-misses must not cost more per byte than a few passes.
func TestScan_LinearWork(t *testing.T) {
	const size = 256 << 10
	const budget = 24 // bytes read per body byte; the worst unit (snl_) reads about 21
	// The separator path is tighter: one table lookup per byte, so a
	// regression there shows.
	tight := map[string]int{"-": 8, "_": 8, "sk-": 14}
	for _, unit := range []string{
		"xoxb" + "-1-",
		"xoxb" + "-",
		"sk-proj" + "-abcdefgh",
		"sk-proj" + "-",
		"sk-ant" + "-ab12-",
		"sk-ant" + "-ab12-x",
		"github" + "_pat_",
		"ghp" + "_",
		"snl" + "_",
		"AKIA",
		"sk_live" + "_",
		"-----BEGIN ",
		"-----BEGIN " + "PRIVATE KEY-----",
		"-----BEGIN " + "PRIVATE KEY-----x-----END ",
		`\\\\\n`,
		"-",
		"_",
		strings.Repeat(`\`, 999) + "nsk-",
		strings.Repeat(`\`, 999) + "nAKIA",
		"sk-",
		"xoxe.xoxp-",
	} {
		b := []byte(strings.Repeat(unit, size/len(unit)+1)[:size])
		limit := budget
		if l, ok := tight[unit]; ok {
			limit = l
		}
		if _, work, _ := scan(b, 0); work > limit*len(b) {
			t.Errorf("%q repeated: read %d bytes for %d, over %dx", unit, work, len(b), limit)
		}
	}
}

// A body with no secret costs at most the scanner's own state: candidates
// are never collected.
func TestScan_Allocations(t *testing.T) {
	for _, unit := range []string{"-", "_", "sk-", "snl_", "ghp_", "xoxb-"} {
		b := []byte(strings.Repeat(unit, (64<<10)/len(unit)))
		if n := testing.AllocsPerRun(10, func() { Scan(b) }); n > 1 {
			t.Errorf("%q repeated: %v allocations per Scan, want at most 1", unit, n)
		}
	}
}

// The candidate passes rely on how init lays out the prefixes.
func TestPrefixLayout(t *testing.T) {
	group := map[int]int{} // recognizer -> its pass: a separator index, or -1 for plain
	in := func(rec, g int) {
		if old, ok := group[rec]; ok && old != g {
			t.Errorf("%s has prefixes in two passes", recognizers[rec].typ)
		}
		group[rec] = g
	}
	for _, e := range plain {
		in(e.rec, -1)
	}
	for k, entries := range bySep {
		for i, e := range entries {
			in(e.rec, k)
			if strings.IndexAny(e.prefix, "_-") != e.off || e.prefix[e.off] != seps[k] {
				t.Errorf("%q: off %d is not its first separator %q", e.prefix, e.off, seps[k])
			}
			if i > 0 && entries[i-1].off < e.off {
				t.Errorf("%q: not sorted by offset descending", e.prefix)
			}
			if (i >= atStart[k]) != (e.off == 0) {
				t.Errorf("%q: atStart %d does not split off == 0", e.prefix, atStart[k])
			}
		}
	}
}

func TestRedact(t *testing.T) {
	var all []string
	for _, fx := range fixtures(t) {
		all = append(all, fx.secret)
	}
	slices.Sort(all)
	b := body("keys: " + strings.Join(all, ` \n `) + " end")
	orig := bytes.Clone(b)
	fs := Scan(b)
	if len(fs) != len(all) {
		t.Fatalf("%d findings, want %d", len(fs), len(all))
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
	if !bytes.HasPrefix(out, []byte(`{"model":"m","max_tokens":16,`)) || !bytes.HasSuffix(out, []byte(` end"}]}`)) {
		t.Errorf("text around the secrets changed: %s", out)
	}
}

func TestRedact_NoFindingsAndBadFindings(t *testing.T) {
	b := body("nothing here")
	if out := Redact(b, nil); !bytes.Equal(out, b) {
		t.Errorf("Redact with no findings = %s, want the input", out)
	}
	if fs := Scan(b); fs != nil {
		t.Errorf("Scan = %+v, want nil", fs)
	}
	// Findings not from Scan are skipped, never a panic.
	bad := []Finding{{"x", 5, 3}, {"x", 2, len(b) + 1}, {"x", 4, 6}, {"x", 1, 2}}
	out := Redact(b, bad)
	if want := string(b[:4]) + "[REDACTED:x]" + string(b[6:]); string(out) != want {
		t.Errorf("Redact with bad findings = %s, want %s", out, want)
	}
}

func TestTypes(t *testing.T) {
	types := Types()
	if !slices.IsSorted(types) || len(types) != len(recognizers) {
		t.Fatalf("Types() = %v, want every type, sorted", types)
	}
	types[0] = "changed"
	if Types()[0] == "changed" {
		t.Error("Types() returned the package's own slice")
	}
	for _, fx := range fixtures(t) {
		if !slices.Contains(Types(), fx.typ) {
			t.Errorf("type %q not in Types()", fx.typ)
		}
	}
}

// Scan shares only read-only package state between goroutines.
func TestScan_Concurrent(t *testing.T) {
	b := body(githubPAT + " " + pemKey + " " + awsKey)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				if len(Scan(b)) != 3 {
					t.Error("concurrent Scan lost a finding")
					return
				}
			}
		})
	}
	wg.Wait()
}

// ScanN stops past its limit, so a body of many keys costs memory for the
// limit, not for the body.
func TestScanN(t *testing.T) {
	b := []byte(strings.Repeat(awsKey+" "+githubPAT+" ", 5000))
	for _, tt := range []struct {
		max      int
		wantOver bool
		maxLen   int
	}{
		{0, false, 10000},
		{10000, false, 10000},
		{9999, true, 10000},
		{1000, true, 1001},
	} {
		fs, over := ScanN(b, tt.max)
		if over != tt.wantOver || len(fs) > tt.maxLen || len(fs) == 0 {
			t.Errorf("ScanN(max %d) = %d findings, over %v; want over %v, at most %d", tt.max, len(fs), over, tt.wantOver, tt.maxLen)
		}
	}
	if fs, over := ScanN(b, 0); over || len(fs) != 10000 {
		t.Errorf("ScanN(0): %d findings, over %v; want all 10000", len(fs), over)
	}
}
