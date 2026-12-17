// Package secrets finds credentials in request bodies and redacts them.
//
// It scans raw bytes, not decoded JSON: it needs no knowledge of the
// provider's protocol and costs no unmarshal on the hot path. A
// replacement holds no quote or backslash, and a match never starts or
// ends inside a JSON escape, so a valid JSON body stays valid. A secret
// written with \uXXXX escapes is not found; nor is one split across
// fields.
//
// Candidates come from literal prefixes: the ones holding '_' or '-' are
// found from those bytes, rare in prose, and the others with a substring
// search. Each candidate then runs its recognizer's anchored expression on
// a bounded window, never on the rest of the body: an unanchored search
// over a large body falls back to Go's slow regexp engine, and a body
// full of near-misses would make every request expensive. The cost is
// linear in the body.
package secrets

import (
	"bytes"
	"regexp"
	"sort"
	"strings"
)

// Finding is one secret in a body: its type, from Types, and its byte
// range [Start, End).
type Finding struct {
	Type       string
	Start, End int
}

type recognizer struct {
	typ      string
	prefixes []string
	// re is anchored at the start and matched on at most window bytes. A
	// longer token is redacted up to the window.
	re     *regexp.Regexp
	window int
	// match, if set, replaces re (private keys, whose END line can be far).
	match func(b []byte, start int, st *scanState) int
	// tail, if set, reports a byte that would continue the token: a match
	// followed by one is part of something longer, not this secret. Set
	// for fixed-length formats only; the others consume their whole token.
	tail func(byte) bool
}

func alnum(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
}

func base64url(c byte) bool { return alnum(c) || c == '-' || c == '_' }

// recognizers are in Types order. Formats are the providers' documented
// ones, loosened where lengths have changed over time.
var recognizers = []recognizer{
	{
		typ:      "anthropic_api_key",
		prefixes: []string{"sk-ant-"},
		re:       regexp.MustCompile(`^sk-ant-[a-z]+[0-9]{2}-[A-Za-z0-9_-]{32,}`),
		window:   1024,
	},
	{
		// Long-term (AKIA) and temporary (ASIA) access key IDs, and two
		// rarer kinds: exactly 16 characters after the prefix.
		typ:      "aws_access_key_id",
		prefixes: []string{"AKIA", "ASIA", "ABIA", "ACCA"},
		re:       regexp.MustCompile(`^(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}`),
		window:   20,
		tail:     alnum,
	},
	{
		// Classic tokens (ghp_, gho_, ghu_, ghs_, ghr_) and fine-grained
		// personal access tokens.
		typ:      "github_token",
		prefixes: []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"},
		re:       regexp.MustCompile(`^(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{50,255})`),
		window:   266,
	},
	{
		typ:      "openai_api_key",
		prefixes: []string{"sk-proj-", "sk-svcacct-", "sk-admin-"},
		re:       regexp.MustCompile(`^sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}`),
		window:   1024,
	},
	{
		typ:      "private_key",
		prefixes: []string{"-----BEGIN "},
		match:    matchPrivateKey,
	},
	{
		// Sentinel's own client keys: base64url of 32 bytes.
		typ:      "sentinel_api_key",
		prefixes: []string{"snl_"},
		re:       regexp.MustCompile(`^snl_[A-Za-z0-9_-]{43}`),
		window:   47,
		tail:     base64url,
	},
	{
		typ:      "slack_token",
		prefixes: []string{"xoxa-", "xoxb-", "xoxp-", "xoxo-", "xoxs-", "xoxr-"},
		re:       regexp.MustCompile(`^xox[abposr]-[A-Za-z0-9-]{10,}`),
		window:   1024,
	},
	{
		// Live secret and restricted keys; test keys are not secrets.
		typ:      "stripe_secret_key",
		prefixes: []string{"sk_live_", "rk_live_"},
		re:       regexp.MustCompile(`^[rs]k_live_[A-Za-z0-9]{20,}`),
		window:   1024,
	},
}

// A prefix and the offset of its first '_' or '-' (-1 for none).
type prefix struct {
	lit string
	rec *recognizer
	sep int
}

var (
	// bySep holds the prefixes found from a separator byte, plainPrefixes
	// the ones found by substring search.
	bySep         = map[byte][]prefix{}
	plainPrefixes []prefix
)

func init() {
	for i := range recognizers {
		r := &recognizers[i]
		for _, lit := range r.prefixes {
			p := prefix{lit: lit, rec: r, sep: strings.IndexAny(lit, "_-")}
			if p.sep < 0 {
				plainPrefixes = append(plainPrefixes, p)
			} else {
				bySep[lit[p.sep]] = append(bySep[lit[p.sep]], p)
			}
		}
	}
}

// Types returns every type a Finding can have, sorted: a closed set,
// safe for metric labels.
func Types() []string {
	out := make([]string, len(recognizers))
	for i, r := range recognizers {
		out[i] = r.typ
	}
	return out
}

// scanState is what one Scan learns about b that later candidates reuse.
type scanState struct {
	// endAt is the offset of the next "-----END " at or after endFrom, or
	// -1 if there is none; endFrom is where that search started.
	endAt, endFrom int
}

// Scan returns the secrets in b, in order and not overlapping, or nil.
// Where two overlap, the one starting first is kept (the longer one if
// both start together): a key inside a private key block is reported as
// the block.
func Scan(b []byte) []Finding {
	var found []Finding
	st := scanState{endFrom: -1}
	try := func(r *recognizer, start int) {
		if !leftBoundary(b, start) {
			return
		}
		end := -1
		if r.match != nil {
			end = r.match(b, start, &st)
		} else if loc := r.re.FindIndex(b[start:min(len(b), start+r.window)]); loc != nil {
			end = start + loc[1]
		}
		if end < 0 || (r.tail != nil && end < len(b) && r.tail(b[end])) {
			return
		}
		found = append(found, Finding{Type: r.typ, Start: start, End: end})
	}
	for _, p := range plainPrefixes {
		for i := 0; ; {
			j := bytes.Index(b[i:], []byte(p.lit))
			if j < 0 {
				break
			}
			try(p.rec, i+j)
			i += j + 1
		}
	}
	for sep, ps := range bySep {
		for i := 0; ; {
			j := bytes.IndexByte(b[i:], sep)
			if j < 0 {
				break
			}
			at := i + j
			for _, p := range ps {
				if start := at - p.sep; start >= 0 && bytes.HasPrefix(b[start:], []byte(p.lit)) {
					try(p.rec, start)
				}
			}
			i = at + 1
		}
	}
	if len(found) == 0 {
		return nil
	}
	sort.Slice(found, func(i, j int) bool {
		if found[i].Start != found[j].Start {
			return found[i].Start < found[j].Start
		}
		return found[i].End > found[j].End
	})
	out := found[:1]
	for _, f := range found[1:] {
		if f.Start >= out[len(out)-1].End {
			out = append(out, f)
		}
	}
	return out
}

var (
	pemBegin = regexp.MustCompile(`^-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----`)
	pemEnd   = regexp.MustCompile(`^-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----`)
)

// maxPrivateKey bounds a key block; a 4096-bit RSA key is about 3.3 KB.
const maxPrivateKey = 64 << 10

// matchPrivateKey matches the whole block: BEGIN line, body and the first
// END line after it. A BEGIN without an END is not a key that can be
// used, and is left. The search for END is shared by every candidate, so
// many BEGIN lines cost one pass, not one each.
func matchPrivateKey(b []byte, start int, st *scanState) int {
	loc := pemBegin.FindIndex(b[start:min(len(b), start+128)])
	if loc == nil {
		return -1
	}
	from := start + loc[1]
	if st.endFrom < 0 || (st.endAt >= 0 && st.endAt < from) {
		st.endFrom = from
		st.endAt = bytes.Index(b[from:], []byte("-----END "))
		if st.endAt >= 0 {
			st.endAt += from
		}
	}
	if st.endAt < 0 || st.endAt-from > maxPrivateKey {
		return -1
	}
	e := pemEnd.FindIndex(b[st.endAt:min(len(b), st.endAt+128)])
	if e == nil {
		return -1
	}
	return st.endAt + e[1]
}

// leftBoundary reports whether a token may start at b[i]: at the start, or
// after a byte that can't be part of one, or right after a JSON escape
// such as \n (the letter belongs to the escape, not to the token).
func leftBoundary(b []byte, i int) bool {
	if i == 0 || !alnum(b[i-1]) {
		return true
	}
	if i >= 2 && b[i-2] == '\\' {
		switch b[i-1] {
		case 'n', 'r', 't', 'b', 'f':
			return true
		}
	}
	return false
}

// Redact returns b with each finding replaced by [REDACTED:<type>]. It
// never changes b; with no findings it returns b itself. fs must be what
// Scan returned for b.
func Redact(b []byte, fs []Finding) []byte {
	if len(fs) == 0 {
		return b
	}
	out := make([]byte, 0, len(b))
	last := 0
	for _, f := range fs {
		out = append(out, b[last:f.Start]...)
		out = append(out, "[REDACTED:"...)
		out = append(out, f.Type...)
		out = append(out, ']')
		last = f.End
	}
	return append(out, b[last:]...)
}
