package telemetry

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
)

const redacted = "[REDACTED]"

type redactingHandler struct {
	next slog.Handler
}

func RedactingHandler(next slog.Handler) slog.Handler {
	return redactingHandler{next: next}
}

func RedactingLogger(logger *slog.Logger) *slog.Logger {
	if logger == nil {
		return slog.New(RedactingHandler(slog.DiscardHandler))
	}
	return slog.New(RedactingHandler(logger.Handler()))
}

func (h redactingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h redactingHandler) Handle(ctx context.Context, record slog.Record) error {
	clean := slog.NewRecord(record.Time, record.Level, record.Message, record.PC)
	record.Attrs(func(attr slog.Attr) bool {
		clean.AddAttrs(redactAttr(attr))
		return true
	})
	return h.next.Handle(ctx, clean)
}

func (h redactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	clean := make([]slog.Attr, len(attrs))
	for i, attr := range attrs {
		clean[i] = redactAttr(attr)
	}
	return redactingHandler{next: h.next.WithAttrs(clean)}
}

func (h redactingHandler) WithGroup(name string) slog.Handler {
	return redactingHandler{next: h.next.WithGroup(name)}
}

func redactAttr(attr slog.Attr) slog.Attr {
	attr.Value = attr.Value.Resolve()
	if sensitiveKey(attr.Key) {
		return slog.String(attr.Key, redacted)
	}
	if attr.Value.Kind() == slog.KindGroup {
		group := attr.Value.Group()
		for i := range group {
			group[i] = redactAttr(group[i])
		}
		return slog.Attr{Key: attr.Key, Value: slog.GroupValue(group...)}
	}
	if attr.Value.Kind() == slog.KindString && containsCredential(attr.Value.String()) {
		return slog.String(attr.Key, redacted)
	}
	if attr.Value.Kind() == slog.KindAny && containsCredential(fmt.Sprint(attr.Value.Any())) {
		return slog.String(attr.Key, redacted)
	}
	return attr
}

func sensitiveKey(key string) bool {
	key = strings.ToLower(strings.NewReplacer("-", "_", ".", "_").Replace(key))
	for _, fragment := range []string{
		"authorization", "cookie", "token", "secret", "password", "authorization_code",
		"device_code", "user_code", "pkce", "verifier", "claim",
	} {
		if strings.Contains(key, fragment) {
			return true
		}
	}
	return false
}

func containsCredential(value string) bool {
	lower := strings.ToLower(value)
	for _, marker := range []string{"bearer ", "authorization_code=", "device_code=", "user_code=", "code_verifier=", "client_secret="} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}
