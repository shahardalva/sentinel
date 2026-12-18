package proxy

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/shahardalva/sentinel/internal/secrets"
)

// Recorder receives a summary of every request, for metrics. The core
// calls it and knows nothing about how it records; internal/telemetry
// implements it with OpenTelemetry. Implementations must be safe for
// concurrent use and cheap: they run on the request's goroutine.
type Recorder interface {
	// RecordRequest is called once per request a Handler serves, after its
	// log line is written.
	RecordRequest(ctx context.Context, info RequestInfo)
	// RecordAuthRejection is called once per request rejected by an Auth
	// given this Recorder (NewAuth(keys, logger, rec).Require). RequireKey
	// passes none. Nothing about the presented key is passed on.
	RecordAuthRejection(ctx context.Context)
	// RecordKeySetSize is called by a key source with the number of digests
	// in the set it now serves: once when it is built, and after every
	// successful refresh. Nothing about the keys themselves is passed on.
	// A process has one key source, so the key metrics have no source
	// label, by design: a second source reporting to the same Recorder
	// would overwrite the first's values.
	RecordKeySetSize(ctx context.Context, n int)
	// RecordKeyRefresh is called by a key source that refreshes, after its
	// initial fetch succeeds and after every refresh; ok is false for a
	// failed refresh, which kept the last good set. A source that never
	// refreshes never calls it. Nothing about the error is passed on.
	RecordKeyRefresh(ctx context.Context, ok bool)
	// RecordKeysStale is called by a key source with a staleness limit
	// once when it starts, with false, and then on every change: true when
	// its last good set has grown too old and it serves UnavailableKeySet,
	// false when a refresh brings a fresh one. A source without a limit
	// never calls it.
	RecordKeysStale(ctx context.Context, stale bool)
}

// RequestInfo summarizes one request for a Recorder. Every field is from a
// closed set or a duration; nothing the client chose (the key, the model,
// the path) is in it.
type RequestInfo struct {
	Upstream string // Options.Upstream, from configuration
	Protocol string // the Provider's Name()
	Status   int    // as logged, including 499 for a client that went away
	// Phase is where the request failed, one of the Phase constants, when
	// Failed is true. A failed stream keeps the status already sent.
	Phase  string
	Failed bool

	RateLimit RateLimitOutcome
	// Ran says which stages started; the duration of one that didn't is
	// zero. Total is the whole request, as in the log's latency_ms.
	Ran               Stages
	RateLimitDuration time.Duration
	ReadBody          time.Duration
	UpstreamTTFB      time.Duration
	Stream            time.Duration
	Scan              time.Duration
	Total             time.Duration

	// Secrets counts the credentials the body scan found, by type, indexed
	// as secrets.Types(); all zero if none or not scanned. SecretsAction
	// is what was done with them, SecretsActionNone if nothing was found.
	Secrets       [secrets.NumTypes]int
	SecretsAction SecretsAction
}

// SecretsAction is what a Handler did with the credentials in a body.
type SecretsAction uint8

const (
	SecretsActionNone   SecretsAction = iota // none found, or not scanned
	SecretsActionRedact                      // redacted; forwarded unless that made the body too large
	SecretsActionBlock                       // answered 400, nothing forwarded
)

var secretsActions = [...]string{SecretsActionNone: "none", SecretsActionRedact: "redact", SecretsActionBlock: "block"}

func (a SecretsAction) String() string {
	if int(a) < len(secretsActions) {
		return secretsActions[a]
	}
	return "unknown"
}

// Request phases, as logged. A failure's phase says where it happened.
const (
	PhaseRateLimit = "rate_limit"
	PhaseReadBody  = "read_body"
	PhaseScan      = "scan"  // scanning the body for credentials, or blocked for them
	PhaseAdmit     = "admit" // waiting for a concurrency slot
	PhaseUpstream  = "upstream"
	PhaseStream    = "stream"
)

// Stages is a set of timed request stages.
type Stages uint8

const (
	StageRateLimit    Stages = 1 << iota // the rate limiter call
	StageReadBody                        // reading the client's body
	StageUpstreamTTFB                    // Forward, until the response headers
	StageStream                          // relaying the response body
	StageScan                            // scanning the body for credentials
)

// Has reports whether every stage in t is in s.
func (s Stages) Has(t Stages) bool { return s&t == t }

// RateLimitOutcome is what the rate limit check decided for a request.
type RateLimitOutcome uint8

const (
	// RateLimitNotChecked: no limiter, no client identity, a rejection
	// before the check, or a client that left during it.
	RateLimitNotChecked RateLimitOutcome = iota
	RateLimitAllowed
	RateLimitLimited    // answered 429
	RateLimitFailOpen   // the limiter failed; the request went ahead
	RateLimitFailClosed // the limiter failed; answered 503
)

var rateLimitOutcomes = [...]string{
	RateLimitNotChecked: "not_checked",
	RateLimitAllowed:    "allowed",
	RateLimitLimited:    "limited",
	RateLimitFailOpen:   "fail_open",
	RateLimitFailClosed: "fail_closed",
}

func (o RateLimitOutcome) String() string {
	if int(o) < len(rateLimitOutcomes) {
		return rateLimitOutcomes[o]
	}
	return "unknown"
}

// throttleBase is the origin of logThrottle's clock. Offsets from it use
// Go's monotonic reading, so a wall-clock step back (NTP, a resumed VM)
// can't hold a throttle shut until the wall clock catches up.
var throttleBase = time.Now()

// logThrottle lets a repeated log line through at most once per interval
// and counts the ones it holds back, so a flood (a Redis outage, a client
// hammering with bad keys) can't fill the log. Each line let through
// reports the count held back since the previous one; the count after the
// last line of a flood is never logged, so a metric, not the log, carries
// totals.
type logThrottle struct {
	// last is the offset from throttleBase of the last line let through,
	// plus one, so that the zero value means none yet.
	last    atomic.Int64
	skipped atomic.Int64
}

// allow reports whether to log at now, and if so how many lines were held
// back since the last one. now must not be before throttleBase; callers
// pass time.Now(), tests a time derived from throttleBase.
func (t *logThrottle) allow(now time.Time, interval time.Duration) (ok bool, suppressed int64) {
	n := int64(now.Sub(throttleBase)) + 1
	last := t.last.Load()
	if (last != 0 && n-last < int64(interval)) || !t.last.CompareAndSwap(last, n) {
		t.skipped.Add(1)
		return false, 0
	}
	return true, t.skipped.Swap(0)
}
