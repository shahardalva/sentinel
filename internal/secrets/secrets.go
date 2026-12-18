// Package secrets finds credentials in request bodies and redacts them.
//
// It scans raw bytes, not decoded JSON: it needs no knowledge of the
// provider's protocol and costs no unmarshal on the hot path. A token's
// characters never include a quote or a backslash, a private key block
// never spans a quote, and a match never starts inside a JSON escape, so
// redacting a valid JSON body leaves it valid.
//
// Not found: a secret written with \uXXXX escapes, one split across
// strings, and the part of a token past its recognizer's maximum length
// (1 KB for the variable-length formats).
//
// Candidates come from literal prefixes: the ones holding '_' or '-' are
// found from those bytes, rare in prose, in one pass per byte shared by
// every recognizer; the others by substring search. Candidates are tried
// as they are found, never collected. Each candidate runs a hand-written matcher that reads a bounded number
// of bytes, and a recognizer skips its candidates inside a token it has
// already matched, or inside a run it has already seen fail. Regular
// expressions are not used: an unanchored one over a large body falls
// back to Go's slow engine, and an anchored one per candidate allocates
// and clears state sized to its window each time. Scan's work is linear
// in the body; a test bounds it per byte.
package secrets

import (
	"bytes"
	"slices"
	"strings"
)

// Finding is one secret in a body: its type, from Types, and its byte
// range [Start, End).
type Finding struct {
	Type       string
	Start, End int
}

// result is a matcher's answer for one candidate: end > 0 on a match;
// otherwise skip is the offset before which every later candidate of the
// same recognizer is sure to fail too. seen is how far it read.
type result struct {
	end, skip, seen int
}

func fail(skip, seen int) result { return result{end: -1, skip: skip, seen: seen} }

type recognizer struct {
	typ      string
	prefixes []string
	match    func(b []byte, start int, st *scanState) result
}

// entry is one recognizer prefix, with the offset of its first separator
// byte ('-' or '_'; -1 for none).
type entry struct {
	rec    int
	prefix string
	off    int
}

// Built in init from recognizers. bySep[k] holds the prefixes whose first
// separator is seps[k], by offset descending: a hit then yields its
// candidates in increasing order, and so does the whole pass for each
// recognizer, since no prefix holds a separator before off. Only within
// one pass: each pass starts the skips over. plain holds the others.
var (
	seps  = [...]byte{'-', '_'}
	bySep [len(seps)][]entry
	plain []entry

	// before[k][c]: some prefix in bySep[k] has c right before its
	// separator. atStart[k]: where its prefixes that start with the
	// separator begin, at the end of bySep[k]. On a hit after any other
	// byte only those are tried: most separators in prose need no more.
	before  [len(seps)][256]bool
	atStart [len(seps)]int
)

// Byte classes.
var alnumC, lowerC, digitC, upperB32C, base64urlC, slackC, hexC, pemWordC [256]bool

func init() {
	for c := 0; c < 256; c++ {
		lower := 'a' <= c && c <= 'z'
		upper := 'A' <= c && c <= 'Z'
		digit := '0' <= c && c <= '9'
		alnumC[c] = lower || upper || digit
		lowerC[c] = lower
		digitC[c] = digit
		upperB32C[c] = upper || '2' <= c && c <= '7'
		base64urlC[c] = alnumC[c] || c == '-' || c == '_'
		slackC[c] = alnumC[c] || c == '-'
		hexC[c] = digit || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
		pemWordC[c] = upper || digit || c == ' '
	}
	for ri := range recognizers {
		for _, p := range recognizers[ri].prefixes {
			e := entry{rec: ri, prefix: p, off: strings.IndexAny(p, "_-")}
			if e.off < 0 {
				plain = append(plain, e)
				continue
			}
			k := bytes.IndexByte(seps[:], p[e.off])
			bySep[k] = append(bySep[k], e)
		}
	}
	for k := range bySep {
		slices.SortStableFunc(bySep[k], func(x, y entry) int { return y.off - x.off })
		atStart[k] = len(bySep[k])
		for i, e := range bySep[k] {
			if e.off > 0 {
				before[k][e.prefix[e.off-1]] = true
			} else if atStart[k] == len(bySep[k]) {
				atStart[k] = i
			}
		}
	}
}

// run returns the end of the run of class bytes starting at i, reading at
// most max of them.
func run(b []byte, i, max int, class *[256]bool) int {
	end := min(len(b), i+max)
	for i < end && class[b[i]] {
		i++
	}
	return i
}

// Maximum token lengths.
const (
	maxToken      = 1024
	maxGitHub     = 255
	maxStripe     = 255
	maxPrivateKey = 64 << 10 // between BEGIN and END; a 4096-bit RSA key is about 3.3 KB
)

// recognizers are in Types order. Formats are the providers' documented
// ones, loosened where lengths have changed over time.
var recognizers = [...]recognizer{
	{typ: "anthropic_api_key", prefixes: []string{"sk-ant-"}, match: matchAnthropic},
	{typ: "aws_access_key_id", prefixes: []string{"AKIA", "ASIA", "ABIA", "ACCA"}, match: matchAWS},
	{typ: "github_token", prefixes: []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"}, match: matchGitHub},
	{typ: "openai_api_key", prefixes: []string{"sk-"}, match: matchOpenAI},
	{typ: "private_key", prefixes: []string{"-----BEGIN "}, match: matchPrivateKey},
	{typ: "sentinel_api_key", prefixes: []string{"snl_"}, match: matchSentinel},
	{typ: "slack_token", prefixes: slackPrefixes, match: matchSlack},
	{typ: "stripe_secret_key", prefixes: []string{"sk_live_", "rk_live_"}, match: matchStripe},
}

// Anthropic: sk-ant-<kind><NN>-<body>, kind such as api or admin.
func matchAnthropic(b []byte, s int, _ *scanState) result {
	i := run(b, s+len("sk-ant-"), 16, &lowerC)
	if i == s+len("sk-ant-") || i+3 > len(b) || !digitC[b[i]] || !digitC[b[i+1]] || b[i+2] != '-' {
		return fail(s+1, min(i+3, len(b)))
	}
	t := i + 3
	e := run(b, t, maxToken, &base64urlC)
	if e-t < 32 {
		// A later candidate inside [s, e) has a shorter body in the same run.
		return fail(e, e)
	}
	return result{end: e, seen: e}
}

// AWS access key IDs: a prefix and exactly 16 base32 characters.
func matchAWS(b []byte, s int, _ *scanState) result {
	e := run(b, s+4, 17, &upperB32C)
	if e-(s+4) != 16 || (e < len(b) && alnumC[b[e]]) {
		return fail(s+1, e)
	}
	return result{end: e, seen: e}
}

// GitHub: classic tokens (gh?_ and 36 or more alphanumerics) and
// fine-grained ones (github_pat_, 22, '_', 59 or more).
func matchGitHub(b []byte, s int, _ *scanState) result {
	if bytes.HasPrefix(b[s:], []byte("github_pat_")) {
		i := s + len("github_pat_")
		j := run(b, i, 23, &alnumC)
		if j-i != 22 || j >= len(b) || b[j] != '_' {
			return fail(s+1, j)
		}
		e := run(b, j+1, maxGitHub+1, &alnumC)
		if n := e - (j + 1); n < 59 || n > maxGitHub {
			return fail(s+1, e)
		}
		return result{end: e, seen: e}
	}
	i := s + len("ghp_")
	e := run(b, i, maxGitHub+1, &alnumC)
	if n := e - i; n < 36 || n > maxGitHub {
		// A prefix may end on this one's '_' (ghp_ghp_...), so skip only
		// to the run; candidates inside it fail leftBoundary anyway.
		return fail(i, e)
	}
	return result{end: e, seen: e}
}

// openaiKinds are the current OpenAI key formats; a bare sk- with exactly
// 48 alphanumerics is the legacy user key.
var openaiKinds = []string{"sk-proj-", "sk-svcacct-", "sk-admin-", "sk-None-"}

func matchOpenAI(b []byte, s int, _ *scanState) result {
	for _, k := range openaiKinds {
		if !bytes.HasPrefix(b[s:], []byte(k)) {
			continue
		}
		i := s + len(k)
		e := run(b, i, maxToken, &base64urlC)
		// Real keys are long and mixed; words joined by hyphens are not.
		var digit, upper bool
		for _, c := range b[i:e] {
			digit = digit || digitC[c]
			upper = upper || 'A' <= c && c <= 'Z'
		}
		if e-i < 40 || !digit || !upper {
			// A later candidate inside the run reads a suffix of it.
			return fail(e, e)
		}
		return result{end: e, seen: e}
	}
	e := run(b, s+len("sk-"), 49, &alnumC)
	if e-(s+len("sk-")) != 48 {
		return fail(s+1, e)
	}
	return result{end: e, seen: e}
}

// Sentinel's own client keys: snl_ and base64url of 32 bytes.
func matchSentinel(b []byte, s int, _ *scanState) result {
	e := run(b, s+len("snl_"), 44, &base64urlC)
	if e-(s+len("snl_")) != 43 {
		return fail(s+1, e)
	}
	return result{end: e, seen: e}
}

// Slack: bot, user, app-level, refresh and rotating tokens. After the
// prefix, a numeric segment, '-', and at least 10 more characters.
var slackPrefixes = []string{"xoxe.xoxp-", "xoxa-", "xoxb-", "xoxo-", "xoxp-", "xoxr-", "xoxs-", "xoxe-", "xapp-"}

func matchSlack(b []byte, s int, _ *scanState) result {
	i := s
	for _, p := range slackPrefixes {
		if bytes.HasPrefix(b[s:], []byte(p)) {
			i = s + len(p)
			break
		}
	}
	d := run(b, i, 16, &digitC)
	if d == i || d >= len(b) || b[d] != '-' {
		return fail(s+1, min(d+1, len(b)))
	}
	e := run(b, d+1, maxToken, &slackC)
	if e-(d+1) < 10 {
		// A later candidate inside the run has a shorter tail in it.
		return fail(e, e)
	}
	return result{end: e, seen: e}
}

// Stripe live secret and restricted keys; test keys are not secrets.
func matchStripe(b []byte, s int, _ *scanState) result {
	i := s + len("sk_live_")
	e := run(b, i, maxStripe+1, &alnumC)
	if n := e - i; n < 20 || n > maxStripe {
		// As for GitHub: sk_live_sk_live_... holds a key after the prefix.
		return fail(i, e)
	}
	return result{end: e, seen: e}
}

// nextCache remembers the first offset of a literal at or after from, so
// candidates in increasing order search each stretch of b once.
type nextCache struct {
	from, at int // at < 0: none at or after from
	valid    bool
}

func (c *nextCache) next(b []byte, from int, lit string, work *int) int {
	if c.valid && from >= c.from && (c.at < 0 || c.at >= from) {
		return c.at
	}
	j := bytes.Index(b[from:], []byte(lit))
	c.from, c.at, c.valid = from, -1, true
	if j >= 0 {
		c.at = from + j
		*work += j + len(lit)
	} else {
		*work += len(b) - from
	}
	return c.at
}

// scanState is what one Scan learns about b that later candidates reuse.
type scanState struct {
	end, begin, quote nextCache
	work              int // bytes read, for the linear-cost test
}

// pemLine parses lead, upper-case words ending in PRIVATE KEY or PRIVATE
// KEY BLOCK (PGP), and "-----", returning the offset after it or -1.
func pemLine(b []byte, s int, lead string) int {
	if !bytes.HasPrefix(b[s:], []byte(lead)) {
		return -1
	}
	i := s + len(lead)
	j := run(b, i, 64, &pemWordC)
	words := b[i:j]
	if !bytes.HasPrefix(b[j:], []byte("-----")) {
		return -1
	}
	for _, kind := range [][]byte{[]byte("PRIVATE KEY"), []byte("PRIVATE KEY BLOCK")} {
		if bytes.HasSuffix(words, kind) && (len(words) == len(kind) || words[len(words)-len(kind)-1] == ' ') {
			return j + len("-----")
		}
	}
	return -1
}

// matchPrivateKey matches a whole block: BEGIN line, body and END line.
// The END must be the first after the BEGIN, within maxPrivateKey, with
// no quote and no other BEGIN in between: a key never spans JSON strings,
// and a BEGIN with no END of its own is not a key.
func matchPrivateKey(b []byte, s int, st *scanState) result {
	h := pemLine(b, s, "-----BEGIN ")
	if h < 0 {
		return fail(s+1, min(s+len("-----BEGIN ")+64, len(b)))
	}
	end := st.end.next(b, h, "-----END ", &st.work)
	if end < 0 || end-h > maxPrivateKey {
		return fail(s+1, h)
	}
	if q := st.quote.next(b, h, `"`, &st.work); q >= 0 && q < end {
		return fail(s+1, h)
	}
	if nb := st.begin.next(b, h, "-----BEGIN ", &st.work); nb >= 0 && nb < end {
		return fail(s+1, h)
	}
	e := pemLine(b, end, "-----END ")
	if e < 0 {
		return fail(s+1, h)
	}
	return result{end: e, seen: h}
}

// NumTypes is the number of types: len(Types()).
const NumTypes = len(recognizers)

// Count returns how many of fs have each type, indexed as Types().
// A finding of a type Types() doesn't list is not counted.
func Count(fs []Finding) (c [NumTypes]int) {
	for _, f := range fs {
		for i := range recognizers {
			if recognizers[i].typ == f.Type {
				c[i]++
				break
			}
		}
	}
	return c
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

// Scan returns the secrets in b, in order and not overlapping, or nil.
// Overlapping matches are merged into one finding with the first one's
// type, so no byte of either is left out.
func Scan(b []byte) []Finding {
	fs, _, _ := scan(b, 0)
	return fs
}

// ScanN is Scan that stops once it has found more than max matches,
// before merging overlaps, and reports whether it did. Its work and memory
// are then bounded by max, not by the body: for a caller that refuses a
// body holding that many. The findings it returns then are not all of them.
func ScanN(b []byte, max int) (fs []Finding, over bool) {
	fs, _, over = scan(b, max)
	return fs, over
}

// scanner is one Scan's state.
type scanner struct {
	b     []byte
	limit int  // stop once more than this many are found; 0: no limit
	over  bool // stopped at limit
	st    scanState
	until [len(recognizers)]int // per recognizer: skip candidates before it
	found []Finding
}

// scan is ScanN, also returning the bytes it read.
func scan(b []byte, limit int) ([]Finding, int, bool) {
	sc := scanner{b: b, limit: limit}
	for k, sep := range seps {
		sc.until = [len(recognizers)]int{}
		for i := 0; ; {
			j := bytes.IndexByte(b[i:], sep)
			if j < 0 {
				sc.st.work += len(b) - i
				break
			}
			sc.st.work += j + 1
			at := i + j
			entries := bySep[k]
			if at > 0 && !before[k][b[at-1]] {
				entries = entries[atStart[k]:]
			}
			if sc.over {
				break
			}
			for _, e := range entries {
				sc.st.work++
				if s := at - e.off; s >= 0 && b[s] == e.prefix[0] && hasPrefixAt(b, s, e.prefix) {
					sc.candidate(e.rec, s)
				}
			}
			i = at + 1
		}
	}
	// Each plain prefix is its own ordered pass, so the recognizer's skip
	// starts over: a later pass may find earlier candidates.
	for _, e := range plain {
		sc.until[e.rec] = 0
		for i := 0; !sc.over; {
			j := bytes.Index(b[i:], []byte(e.prefix))
			if j < 0 {
				sc.st.work += len(b) - i
				break
			}
			sc.st.work += j + 1
			sc.candidate(e.rec, i+j)
			i += j + 1
		}
	}
	found := sc.found
	if len(found) == 0 {
		return nil, sc.st.work, false
	}
	slices.SortFunc(found, func(x, y Finding) int {
		if x.Start != y.Start {
			return x.Start - y.Start
		}
		return y.End - x.End
	})
	out := found[:1]
	for _, f := range found[1:] {
		if last := &out[len(out)-1]; f.Start < last.End {
			last.End = max(last.End, f.End)
		} else {
			out = append(out, f)
		}
	}
	return out, sc.st.work, sc.over
}

func hasPrefixAt(b []byte, s int, p string) bool {
	return len(b)-s >= len(p) && string(b[s:s+len(p)]) == p
}

// candidate tries recognizer ri at s. A recognizer's candidates come in
// increasing order within a pass, so one that starts inside a token it
// matched, or a run it saw fail, is skipped; the same offset twice is
// skipped too.
func (sc *scanner) candidate(ri, s int) {
	sc.st.work++
	if s < sc.until[ri] || !leftBoundary(sc.b, s) {
		return
	}
	r := &recognizers[ri]
	res := r.match(sc.b, s, &sc.st)
	sc.st.work += max(res.seen-s, 1)
	if res.end > s {
		sc.found = append(sc.found, Finding{Type: r.typ, Start: s, End: res.end})
		sc.until[ri] = res.end
		sc.over = sc.limit > 0 && len(sc.found) > sc.limit
	} else {
		sc.until[ri] = max(sc.until[ri], res.skip, s+1)
	}
}

// leftBoundary reports whether a token may start at b[i]: at the start,
// after a byte that can't be part of one, or right after a JSON escape
// (\n, \r, \t, \b, \f or \uXXXX), whose letters belong to the escape.
func leftBoundary(b []byte, i int) bool {
	// The letter of an escape such as \r is not text: a token starting
	// there would end the redaction inside the escape.
	if i > 0 && b[i-1] == '\\' && escapeAt(b, i-1) {
		return false
	}
	if i == 0 || !alnumC[b[i-1]] {
		return true
	}
	if i >= 2 && escapeAt(b, i-2) {
		switch b[i-1] {
		case 'n', 'r', 't', 'b', 'f':
			return true
		}
	}
	return i >= 6 && b[i-5] == 'u' && escapeAt(b, i-6) &&
		hexC[b[i-4]] && hexC[b[i-3]] && hexC[b[i-2]] && hexC[b[i-1]]
}

// escapeAt reports whether the backslash at b[j] starts an escape: it
// ends an odd run of backslashes (\\ is an escaped backslash).
func escapeAt(b []byte, j int) bool {
	n := 0
	for k := j; k >= 0 && b[k] == '\\'; k-- {
		n++
	}
	return n%2 == 1
}

// Redact returns b with each finding replaced by [REDACTED:<type>]. It
// never changes b; with no findings it returns b itself. fs should be
// what Scan returned for b; a finding out of order or out of range is
// skipped rather than trusted.
func Redact(b []byte, fs []Finding) []byte {
	if len(fs) == 0 {
		return b
	}
	out := make([]byte, 0, len(b))
	last := 0
	for _, f := range fs {
		if f.Start < last || f.End <= f.Start || f.End > len(b) {
			continue
		}
		out = append(out, b[last:f.Start]...)
		out = append(out, "[REDACTED:"...)
		out = append(out, f.Type...)
		out = append(out, ']')
		last = f.End
	}
	return append(out, b[last:]...)
}
