package secrets

import (
	"fmt"
	"strings"
	"testing"
)

// prose is ordinary English, the bulk of a real prompt; it holds no
// recognizer's prefix.
const prose = "The quick brown fox jumps over the lazy dog while the gateway " +
	"checks every request for credentials before it reaches the provider. "

// chat returns a Messages API body of about size bytes of prose, with
// extra inserted in the middle.
func chat(size int, extra string) []byte {
	text := strings.Repeat(prose, size/len(prose)+1)[:size]
	mid := len(text) / 2
	return body(text[:mid] + extra + text[mid:])
}

func BenchmarkScan(b *testing.B) {
	for _, size := range []int{1 << 10, 32 << 10, 1 << 20} {
		for _, c := range []struct {
			name, extra string
		}{
			{"clean", ""},
			{"one_secret", " " + githubPAT + " "},
		} {
			body := chat(size, c.extra)
			b.Run(fmt.Sprintf("%s/%dKB", c.name, size>>10), func(b *testing.B) {
				b.SetBytes(int64(len(body)))
				b.ReportAllocs()
				for b.Loop() {
					fs := Scan(body)
					_ = Redact(body, fs)
				}
			})
		}
	}
}

// A body built to make the scanner work: every prefix, many times, never
// a whole secret. The cost must stay linear in the size.
func BenchmarkScan_Adversarial(b *testing.B) {
	unit := "AKIA" + strings.Repeat("A", 20) + " xAKIA" + strings.Repeat("B", 16) + " ghp_short sk-ant-ab12-x sk-proj-abcdefgh snl_x xoxb-1-x xoxb- sk_live_x github_pat_ " +
		"-----BEGIN PRIVATE KEY-----\\nabc "
	for _, size := range []int{32 << 10, 1 << 20} {
		body := body(strings.Repeat(unit, size/len(unit)+1)[:size])
		b.Run(fmt.Sprintf("%dKB", size>>10), func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for b.Loop() {
				_ = Scan(body)
			}
		})
	}
}
