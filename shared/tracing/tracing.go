// Package tracing は、1つの要求がサービスをまたいでも変わらない trace-id（W3C Trace Context）を、iam の中と外への呼び出しで
// 引き継ぐ（ADR 0140）。値の形と作り方は imohiyoko-go の trace と同じ。
//
// trace-id は記録をつなぐ目印で、呼び出し元が自由に決められる。認証・認可・レートリミットなどの判断に使わない。
package tracing

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/imohiyoko/imohiyoko-go/trace"

	"github.com/imohiyoko/iam/shared/audit"
)

// FromRequest は要求の trace-id を持つ ctx を返す。accept なら呼び出し元の traceparent を引き継ぐ。引き継がないか、無いか、
// 形が合わなければ新しく作る。
func FromRequest(r *http.Request, accept bool) context.Context {
	if vs := r.Header.Values(trace.Header); accept && len(vs) == 1 {
		if id, ok := trace.Parse(vs[0]); ok {
			return trace.WithID(r.Context(), id)
		}
	}
	return trace.WithID(r.Context(), trace.NewID())
}

// Propagate は、要求の ctx に trace-id があれば、外への要求 r に traceparent を付ける。運営者・Org・連携先が登録した宛先への
// 呼び出しに使う（IdP や漏えいの照会先など、第三者の公開のサービスには付けない）。
func Propagate(r *http.Request) {
	if p := trace.Parent(r.Context()); p != "" {
		r.Header.Set(trace.Header, p)
	}
}

// ForEvents は、まとめて送るイベントがすべて同じ trace-id なら、それを持つ ctx を返す。違うものが混ざれば ctx のまま
// （1つの要求の続きではない。イベントごとの trace_id は本文にある）。
func ForEvents(ctx context.Context, events []audit.Event) context.Context {
	if len(events) == 0 {
		return ctx
	}
	for _, e := range events[1:] {
		if e.TraceID != events[0].TraceID {
			return ctx
		}
	}
	return trace.WithID(ctx, events[0].TraceID)
}

// LogHandler は ctx の trace-id を trace_id としてログに足す。attrs は ctx からほかの項目を足す（nil なら足さない）。
func LogHandler(h slog.Handler, attrs func(context.Context) []slog.Attr) slog.Handler {
	if x, ok := h.(logHandler); ok {
		h = x.Handler // 2回包まない
	}
	return logHandler{h, attrs}
}

type logHandler struct {
	slog.Handler
	attrs func(context.Context) []slog.Attr
}

func (h logHandler) Handle(ctx context.Context, r slog.Record) error {
	if id := trace.ID(ctx); id != "" {
		r = r.Clone()
		r.AddAttrs(slog.String("trace_id", id))
		if h.attrs != nil {
			r.AddAttrs(h.attrs(ctx)...)
		}
	}
	return h.Handler.Handle(ctx, r)
}

func (h logHandler) WithAttrs(as []slog.Attr) slog.Handler {
	return logHandler{h.Handler.WithAttrs(as), h.attrs}
}

func (h logHandler) WithGroup(name string) slog.Handler {
	return logHandler{h.Handler.WithGroup(name), h.attrs}
}
