package policy

import "regexp"

var (
	reBearer   = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}`)
	reSkKey    = regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{8,}\b`)
	reGH       = regexp.MustCompile(`\bgh[po]_[A-Za-z0-9]{20,}\b`)
	reGoogle   = regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{20,}\b`)
	reSlack    = regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{8,}\b`)
	reKeyValue = regexp.MustCompile(`(?i)\b(token|key|secret|password)=([A-Za-z0-9+/=]{32,}|[0-9a-fA-F]{32,})`)
)

// Redact scrubs secret-looking material from a string.
func Redact(s string) string {
	s = reBearer.ReplaceAllString(s, "Bearer [REDACTED]")
	s = reSkKey.ReplaceAllString(s, "sk-[REDACTED]")
	s = reGH.ReplaceAllString(s, "[REDACTED]")
	s = reGoogle.ReplaceAllString(s, "[REDACTED]")
	s = reSlack.ReplaceAllString(s, "[REDACTED]")
	s = reKeyValue.ReplaceAllString(s, "${1}=[REDACTED]")
	return s
}
