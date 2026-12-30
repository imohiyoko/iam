// Package metrics は iam の障害を見つけるためのメトリクスを集め、Prometheus の形式で出す（design.md 6.8、ADR 0157）。
//
// 出すのは件数・時間・時刻だけで、ユーザー・Org・realm・連携先の ID、IP、パスの中の値は載せない。ラベルの値は、コードで決まる
// もの（経路の型、イベントの種類など）に限る（外から来る値をラベルにすると、系列がいくらでも増える）。
package metrics

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/imohiyoko/iam/shared/clock"
)

// Path はメトリクスを返すパス。
const Path = "/metrics"

// Metrics は 1 つのプロセスのメトリクス。
type Metrics struct {
	clock    clock.Clock
	started  time.Time
	registry *prometheus.Registry

	httpRequests *prometheus.CounterVec
	httpDuration *prometheus.HistogramVec
	httpInFlight *prometheus.GaugeVec

	storageTx       *prometheus.CounterVec
	storageWait     *prometheus.HistogramVec
	storageDuration *prometheus.HistogramVec
	storageInFlight *prometheus.GaugeVec

	ephemeralOps      *prometheus.CounterVec
	ephemeralDuration *prometheus.HistogramVec

	events *prometheus.CounterVec

	outboxMessages *prometheus.CounterVec
	outboxMu       sync.Mutex
	outboxOldest   map[string]time.Time

	jobRuns     *prometheus.CounterVec
	jobSuccess  *prometheus.GaugeVec
	jobInterval *prometheus.GaugeVec
}

// storageBuckets は保存先の操作の時間の区切り（秒）。
var storageBuckets = []float64{.0005, .001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10}

// New はメトリクスの入れ物を作る。version はビルドで埋め込んだバージョン。
func New(clk clock.Clock, version string) *Metrics {
	m := &Metrics{
		clock: clk, started: clk.Now(), registry: prometheus.NewRegistry(), outboxOldest: map[string]time.Time{},

		httpRequests: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "iam_http_requests_total",
			Help: "HTTP requests by listener, route pattern, method and status code."}, []string{"listener", "route", "method", "code"}),
		httpDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "iam_http_request_duration_seconds",
			Help:    "Time to answer an HTTP request. Login and recovery requests include the minimum response time (security.login.min_response_time).",
			Buckets: []float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30}}, []string{"listener", "route", "method"}),
		httpInFlight: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "iam_http_requests_in_flight",
			Help: "HTTP requests being handled."}, []string{"listener"}),

		storageTx: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "iam_storage_transactions_total",
			Help: "Storage transactions by outcome (committed, rolled_back: the operation itself was refused, canceled: the caller went away, error: the storage failed)."},
			[]string{"outcome"}),
		storageWait: prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "iam_storage_transaction_wait_seconds",
			Help: "Time a transaction waited for a connection and for its turn, by kind (write: serialized with other writes, read: read-only, takes no turn).", Buckets: storageBuckets}, []string{"kind"}),
		storageDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "iam_storage_transaction_duration_seconds",
			Help: "Time a transaction took from its turn to commit or rollback, excluding the wait, by kind (write, read).", Buckets: storageBuckets}, []string{"kind"}),
		storageInFlight: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "iam_storage_transactions_in_flight",
			Help: "Storage transactions waiting or running, by kind (write, read)."}, []string{"kind"}),

		ephemeralOps: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "iam_ephemeral_operations_total",
			Help: "Ephemeral store (Redis or in-memory) operations by outcome (ok, rejected, canceled, error: the store failed)."}, []string{"operation", "outcome"}),
		ephemeralDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "iam_ephemeral_operation_duration_seconds",
			Help: "Time an ephemeral store operation took.", Buckets: storageBuckets}, []string{"operation"}),

		events: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "iam_events_total",
			Help: "Audit events recorded (committed) by type and result."}, []string{"type", "result"}),

		outboxMessages: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "iam_outbox_messages_total",
			Help: "Outbox messages taken for delivery by outcome (undelivered messages are tried again, so one message can count many times)."},
			[]string{"topic", "outcome"}),

		jobRuns: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "iam_job_runs_total",
			Help: "Runs of background jobs by outcome (success, failure)."}, []string{"name", "outcome"}),
		jobSuccess: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "iam_job_last_success_timestamp_seconds",
			Help: "Unix time of the last successful run of a background job (the start time of the process until the first one)."}, []string{"name"}),
		jobInterval: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "iam_job_interval_seconds",
			Help: "Configured interval of a background job."}, []string{"name"}),
	}
	info := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "iam_build_info", Help: "Version of the running binary; always 1."}, []string{"version"})
	info.WithLabelValues(version).Set(1)
	m.registry.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}), info,
		m.httpRequests, m.httpDuration, m.httpInFlight, m.storageTx, m.storageWait, m.storageDuration, m.storageInFlight,
		m.ephemeralOps, m.ephemeralDuration, m.events, m.outboxMessages, outboxAge{m}, m.jobRuns, m.jobSuccess, m.jobInterval)
	// 一度も起きていない失敗も 0 として出す（最初の 1 回の増加を increase で見落とさないように）。
	for _, o := range []string{outcomeCommitted, outcomeRolledBack, outcomeCanceled, outcomeError} {
		m.storageTx.WithLabelValues(o)
	}
	for _, k := range []string{kindWrite, kindRead} {
		m.storageInFlight.WithLabelValues(k)
	}
	for _, op := range []string{"get", "set", "delete", "take", "incr"} {
		m.ephemeralOps.WithLabelValues(op, outcomeError)
	}
	return m
}

// Handler はメトリクスを返すハンドラ（GET /metrics だけ）。認証は無いので、内部のネットワークだけに出す。
func (m *Metrics) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET "+Path, promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{Registry: m.registry, MaxRequestsInFlight: 4, Timeout: 10 * time.Second}))
	return mux
}

// DB は store が database/sql の接続を持つなら（SQLite・PostgreSQL のアダプタ）、接続のプールの状態を name で出す。
func (m *Metrics) DB(store any, name string) {
	if s, ok := store.(interface{ DB() *sql.DB }); ok {
		m.registry.MustRegister(collectors.NewDBStatsCollector(s.DB(), name))
	}
}

// Job は定期の処理 name の結果を受け取る関数を返す。m が nil なら nil（呼び出し側は nil なら何もしない）。
func (m *Metrics) Job(name string, interval time.Duration) func(error) {
	if m == nil {
		return nil
	}
	ok, failed := m.jobRuns.WithLabelValues(name, "success"), m.jobRuns.WithLabelValues(name, "failure")
	last := m.jobSuccess.WithLabelValues(name)
	last.Set(unix(m.started))
	m.jobInterval.WithLabelValues(name).Set(interval.Seconds())
	return func(err error) {
		switch {
		case err == nil:
			ok.Inc()
			last.Set(unix(m.clock.Now()))
		case errors.Is(err, context.Canceled): // 止めるところ
		default:
			failed.Inc()
		}
	}
}

func unix(t time.Time) float64 { return float64(t.UnixNano()) / 1e9 }

// OutboxRead は topic の未配送のメッセージを読んだときに、一番古いものを積んだ時刻（無ければゼロ値）を受け取る（eventlog.RelayObserver）。
func (m *Metrics) OutboxRead(topic string, oldest time.Time) {
	m.outboxMu.Lock()
	defer m.outboxMu.Unlock()
	m.outboxOldest[topic] = oldest
}

// OutboxSent は読んだメッセージのうち送れた数と残った数を受け取る（eventlog.RelayObserver）。
func (m *Metrics) OutboxSent(topic string, delivered, undelivered int) {
	m.outboxMessages.WithLabelValues(topic, "delivered").Add(float64(delivered))
	m.outboxMessages.WithLabelValues(topic, "undelivered").Add(float64(undelivered))
	if undelivered == 0 {
		m.OutboxRead(topic, time.Time{})
	}
}

// outboxAge は送信待ちの一番古いメッセージの経過時間を、集めるときに計算する（送り先が応答せずに止まっている間も増える）。
type outboxAge struct{ m *Metrics }

var outboxAgeDesc = prometheus.NewDesc("iam_outbox_oldest_pending_age_seconds",
	"Age of the oldest undelivered outbox message this instance saw; 0 when nothing is waiting.", []string{"topic"}, nil)

func (c outboxAge) Describe(ch chan<- *prometheus.Desc) { ch <- outboxAgeDesc }

func (c outboxAge) Collect(ch chan<- prometheus.Metric) {
	now := c.m.clock.Now()
	c.m.outboxMu.Lock()
	defer c.m.outboxMu.Unlock()
	for topic, oldest := range c.m.outboxOldest {
		age := 0.0
		if !oldest.IsZero() {
			age = max(now.Sub(oldest).Seconds(), 0)
		}
		ch <- prometheus.MustNewConstMetric(outboxAgeDesc, prometheus.GaugeValue, age, topic)
	}
}
