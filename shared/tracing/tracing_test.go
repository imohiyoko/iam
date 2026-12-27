package tracing_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/imohiyoko/imohiyoko-go/trace"

	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/tracing"
)

const (
	id     = "4bf92f3577b34da6a3ce929d0e0e4736"
	parent = "00-" + id + "-00f067aa0ba902b7-01"
)

func TestFromRequest(t *testing.T) {
	for _, c := range []struct {
		name   string
		values []string
		accept bool
		want   bool
	}{
		{"accepted", []string{parent}, true, true},
		{"not accepted", []string{parent}, false, false},
		{"missing", nil, true, false},
		{"malformed", []string{"00-" + id + "\n-x"}, true, false},
		{"all zero", []string{"00-00000000000000000000000000000000-00f067aa0ba902b7-01"}, true, false},
		{"repeated", []string{parent, parent}, true, false},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header[trace.Header] = c.values
		got := trace.ID(tracing.FromRequest(r, c.accept))
		if len(got) != 32 || (got == id) != c.want {
			t.Errorf("%s: %q", c.name, got)
		}
	}
}

func TestPropagate(t *testing.T) {
	send := func(ctx context.Context) string {
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://example.com", nil)
		if err != nil {
			t.Fatal(err)
		}
		tracing.Propagate(r)
		got, _ := trace.Parse(r.Header.Get(trace.Header))
		return got
	}
	ctx := trace.WithID(t.Context(), id)
	if send(ctx) != id || send(t.Context()) != "" {
		t.Fatal("traceparent does not follow the context")
	}
	a, b := audit.Event{TraceID: id}, audit.Event{TraceID: trace.NewID()}
	for _, c := range []struct {
		events []audit.Event
		want   string
	}{{[]audit.Event{a, a}, id}, {[]audit.Event{a, b}, ""}, {[]audit.Event{a, {}}, ""}, {[]audit.Event{{}}, ""}, {nil, ""}} {
		if got := send(tracing.ForEvents(t.Context(), c.events)); got != c.want {
			t.Errorf("%d events: %q, want %q", len(c.events), got, c.want)
		}
	}
}

func TestLogHandler(t *testing.T) {
	var out bytes.Buffer
	extra := func(context.Context) []slog.Attr { return []slog.Attr{slog.String("request_id", "req_1")} }
	h := tracing.LogHandler(tracing.LogHandler(slog.NewJSONHandler(&out, nil), extra), extra)
	log := slog.New(h).With("a", 1)
	log.InfoContext(trace.WithID(t.Context(), id), "x", "b", 2)
	var got map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got["trace_id"] != id || got["request_id"] != "req_1" || got["a"] != 1.0 || got["b"] != 2.0 {
		t.Fatalf("log = %s, %v", out.Bytes(), err)
	}
	if n := bytes.Count(out.Bytes(), []byte("trace_id")); n != 1 {
		t.Fatalf("trace_id appears %d times", n)
	}
	out.Reset()
	log.InfoContext(t.Context(), "background")
	if bytes.Contains(out.Bytes(), []byte("trace_id")) || bytes.Contains(out.Bytes(), []byte("request_id")) {
		t.Fatalf("log = %s", out.Bytes())
	}
}
