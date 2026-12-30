package metrics

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/imohiyoko/iam/adapters/storage/memory"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/clock"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/port"
)

var start = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func scrape(t *testing.T, m *Metrics) string {
	t.Helper()
	w := httptest.NewRecorder()
	m.Handler().ServeHTTP(w, httptest.NewRequest("GET", Path, nil))
	if w.Code != 200 {
		t.Fatalf("scrape: %d %s", w.Code, w.Body)
	}
	return w.Body.String()
}

func want(t *testing.T, out string, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if !strings.Contains("\n"+out, "\n"+l+"\n") {
			t.Errorf("missing %q in:\n%s", l, grep(out, l[:strings.IndexAny(l, "{ ")]))
		}
	}
}

func grep(out, name string) string {
	var b strings.Builder
	for l := range strings.Lines(out) {
		if strings.HasPrefix(l, name) {
			b.WriteString(l)
		}
	}
	return b.String()
}

func TestHTTPLabelsAreBounded(t *testing.T) {
	m := New(clock.NewFake(start), "v1")
	h := m.HTTP("public", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/early":
			w.WriteHeader(http.StatusEarlyHints)
			w.WriteHeader(http.StatusTeapot)
		case "/panic":
			panic(http.ErrAbortHandler)
		case "/users/alice":
			SetRoute(r.Context(), "GET /users/{id}")
			_, _ = io.WriteString(w, "ok")
		default:
			SetRoute(r.Context(), "")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	for _, x := range [][2]string{{"GET", "/users/alice"}, {"GET", "/secret-path"}, {"EVIL", "/early"}, {"POST", "/panic"}} {
		func() {
			defer func() { _ = recover() }()
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(x[0], x[1], nil))
		}()
	}
	out := scrape(t, m)
	want(t, out,
		`iam_http_requests_total{code="200",listener="public",method="GET",route="/users/{id}"} 1`,
		`iam_http_requests_total{code="404",listener="public",method="GET",route="unmatched"} 1`,
		`iam_http_requests_total{code="418",listener="public",method="other",route="other"} 1`,
		`iam_http_requests_total{code="500",listener="public",method="POST",route="other"} 1`,
		`iam_http_requests_in_flight{listener="public"} 0`,
		`iam_build_info{version="v1"} 1`)
	for _, s := range []string{"alice", "secret-path", "EVIL"} {
		if strings.Contains(out, s) {
			t.Errorf("request data %q leaked into the metrics", s)
		}
	}
}

// 確定した監査イベントだけを数え、処理が断ったものと保存先の失敗を分ける。
func TestStorageOutcomes(t *testing.T) {
	clk := clock.NewFake(start)
	m := New(clk, "")
	s := m.Storage(memory.New(clk))
	ctx := context.Background()
	record := func(ret error) error {
		return s.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
			if _, err := eventlog.Record(ctx, tx, clk, audit.Event{Type: "login.failed", Result: audit.ResultFailure}); err != nil {
				return err
			}
			return ret
		})
	}
	if err := record(nil); err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{errs.NotFound, errors.New("refused"), context.Canceled, errs.New(errs.KindUnavailable, "busy"), fmt.Errorf("write: %w", sqlState{})} {
		if got := record(err); !errors.Is(got, err) {
			t.Fatalf("got %v, want %v", got, err)
		}
	}
	down := m.Storage(brokenStorage{})
	if err := down.Tx(ctx, func(context.Context, port.Tx) error { return nil }); err == nil {
		t.Fatal("no error")
	}
	if err := s.View(ctx, func(ctx context.Context, tx port.Tx) error { _, err := tx.Realms().List(ctx); return err }); err != nil {
		t.Fatal(err)
	}
	want(t, scrape(t, m),
		`iam_events_total{result="failure",type="login.failed"} 1`,
		`iam_storage_transactions_total{outcome="committed"} 2`,
		`iam_storage_transactions_total{outcome="rolled_back"} 2`,
		`iam_storage_transactions_total{outcome="canceled"} 1`,
		`iam_storage_transactions_total{outcome="error"} 3`,
		`iam_storage_transaction_wait_seconds_count{kind="write"} 7`,
		`iam_storage_transaction_duration_seconds_count{kind="write"} 6`,
		`iam_storage_transactions_in_flight{kind="write"} 0`,
		`iam_storage_transaction_wait_seconds_count{kind="read"} 1`,
		`iam_storage_transactions_in_flight{kind="read"} 0`)
}

type sqlState struct{}

func (sqlState) Error() string    { return "disk full" }
func (sqlState) SQLState() string { return "53100" }

type brokenStorage struct{ port.Storage }

func (brokenStorage) Tx(context.Context, func(context.Context, port.Tx) error) error {
	return errors.New("connection refused")
}

type ephemeralStub struct {
	port.EphemeralStore
	err error
}

func (e ephemeralStub) Incr(context.Context, string, time.Duration) (int64, error) { return 1, e.err }

func TestEphemeralOutcomes(t *testing.T) {
	m := New(clock.NewFake(start), "")
	for _, err := range []error{nil, errs.New(errs.KindInvalid, "ttl"), errs.New(errs.KindUnavailable, "down"), errors.New("down"), context.Canceled} {
		if _, got := m.Ephemeral(ephemeralStub{err: err}).Incr(context.Background(), "k", time.Second); got != err {
			t.Fatalf("got %v, want %v", got, err)
		}
	}
	want(t, scrape(t, m),
		`iam_ephemeral_operations_total{operation="incr",outcome="ok"} 1`,
		`iam_ephemeral_operations_total{operation="incr",outcome="rejected"} 1`,
		`iam_ephemeral_operations_total{operation="incr",outcome="error"} 2`,
		`iam_ephemeral_operations_total{operation="incr",outcome="canceled"} 1`,
		`iam_ephemeral_operation_duration_seconds_count{operation="incr"} 5`)
}

type sink struct{ err error }

func (s *sink) Emit(context.Context, []audit.Event) error { return s.err }

// 送り先が止まれば送信待ちの経過時間が伸び、直れば 0 に戻る。
func TestOutboxAge(t *testing.T) {
	clk := clock.NewFake(start)
	m := New(clk, "")
	s, dst := memory.New(clk), &sink{err: errors.New("down")}
	r := &eventlog.Relay{Storage: s, Sink: dst, Clock: clk, Observer: m}
	ctx := context.Background()
	flush := func(ok bool) {
		t.Helper()
		if _, err := r.Flush(ctx); (err == nil) != ok {
			t.Fatalf("flush: %v", err)
		}
	}
	flush(true)
	want(t, scrape(t, m), `iam_outbox_oldest_pending_age_seconds{topic="audit"} 0`)
	if err := s.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		_, err := eventlog.Record(ctx, tx, clk, audit.Event{Type: "x", Result: audit.ResultSuccess})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	flush(false)
	clk.Advance(90 * time.Second)
	want(t, scrape(t, m), `iam_outbox_oldest_pending_age_seconds{topic="audit"} 90`, `iam_outbox_messages_total{outcome="undelivered",topic="audit"} 1`)
	dst.err = nil
	flush(true)
	want(t, scrape(t, m), `iam_outbox_oldest_pending_age_seconds{topic="audit"} 0`, `iam_outbox_messages_total{outcome="delivered",topic="audit"} 1`)
}

func TestJobs(t *testing.T) {
	if (*Metrics)(nil).Job("x", time.Second) != nil {
		t.Fatal("a nil Metrics must not observe")
	}
	clk := clock.NewFake(start)
	m := New(clk, "")
	done := m.Job("scheduler", 5*time.Second)
	clk.Advance(time.Minute)
	done(errors.New("x"))
	done(errors.Join(nil, context.Canceled))
	want(t, scrape(t, m), `iam_job_last_success_timestamp_seconds{name="scheduler"} 1.7672256e+09`,
		`iam_job_runs_total{name="scheduler",outcome="failure"} 1`, `iam_job_interval_seconds{name="scheduler"} 5`)
	done(nil)
	want(t, scrape(t, m), `iam_job_last_success_timestamp_seconds{name="scheduler"} 1.76722566e+09`, `iam_job_runs_total{name="scheduler",outcome="success"} 1`)
}

// アラートの例と運用の文書に書いた名前は、実際に出しているもの。
func TestDocumentedNamesExist(t *testing.T) {
	m := New(clock.NewFake(start), "")
	m.HTTP("public", http.NotFoundHandler()).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	_ = m.Storage(memory.New(clock.NewFake(start))).Tx(context.Background(), func(ctx context.Context, tx port.Tx) error {
		_, err := eventlog.Record(ctx, tx, clock.NewFake(start), audit.Event{Type: "x", Result: audit.ResultSuccess})
		return err
	})
	_, _ = m.Ephemeral(ephemeralStub{}).Incr(context.Background(), "k", time.Second)
	m.Job("x", time.Second)
	m.OutboxSent("x", 1, 0)
	out := scrape(t, m)
	for _, f := range []string{"../../docs/prometheus-alerts.yaml", "../../docs/operations.md"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		names := regexp.MustCompile(`\biam_(http|storage|ephemeral|events|outbox|job|build)_[a-z_]+`).FindAllString(string(b), -1)
		if len(names) == 0 {
			t.Errorf("%s: no metrics", f)
		}
		for _, n := range names {
			if grep(out, n) == "" {
				t.Errorf("%s: %s is not exported", f, n)
			}
		}
	}
}
