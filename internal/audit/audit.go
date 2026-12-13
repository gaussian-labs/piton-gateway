package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Event is a strictly zero-prompt-body metadata audit record (verifiable ZDR).
type Event struct {
	Timestamp     string `json:"ts"`
	Provider      string `json:"provider"`
	Route         string `json:"route"`
	KeyID         string `json:"key_id"`
	RunID         string `json:"run_id,omitempty"`
	AgentID       string `json:"agent_id,omitempty"`
	Mode          string `json:"mode"`
	Model         string `json:"model,omitempty"`
	Status        int    `json:"status"`
	Stream        bool   `json:"stream"`
	Final         bool   `json:"final"`
	CostMicroUSD  int64  `json:"cost_micro_usd"`
	InputTokens   int64  `json:"input_tokens,omitempty"`
	CachedTokens  int64  `json:"cached_tokens,omitempty"`
	OutputTokens  int64  `json:"output_tokens,omitempty"`
	LoopState     string `json:"loop_state,omitempty"`
	BlockedReason string `json:"blocked_reason,omitempty"`
	WouldBlock    bool   `json:"shadow_would_block,omitempty"`
	OverheadMS    int64  `json:"overhead_ms"`
	ErrorSnippet  string `json:"error_snippet,omitempty"`
}

var (
	reBearer = regexp.MustCompile(`(?i)Bearer\s+[A-Za-z0-9._\-+/=]+`)
	reSK     = regexp.MustCompile(`sk-(?:ant-)?[A-Za-z0-9_\-]{16,}`)
	rePTN    = regexp.MustCompile(`ptn_(?:local_)?[A-Za-z0-9_\-]{16,}`)
	// Handles both legacy 40-char and Oct 2026 520+ char stateless GitHub ghs_* tokens.
	reGH      = regexp.MustCompile(`gh[pousr]_[A-Za-z0-9_.\-]{30,}`)
	reAIza    = regexp.MustCompile(`AIza[0-9A-Za-z\-_]{30,}`)
	reAKIA    = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	reBasic   = regexp.MustCompile(`(?i)Basic\s+[A-Za-z0-9+/=]{12,}`)
	reXAPIKey = regexp.MustCompile(`(?i)x-api-key[:=]\s*[^\s,"']+`)
	reJWT     = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)
)

// ScrubSecrets redacts raw credentials from any error snippet before logging.
func ScrubSecrets(s string) string {
	if s == "" {
		return ""
	}
	s = reBearer.ReplaceAllString(s, "Bearer [REDACTED]")
	s = reBasic.ReplaceAllString(s, "Basic [REDACTED]")
	s = reXAPIKey.ReplaceAllString(s, "x-api-key=[REDACTED]")
	s = reSK.ReplaceAllString(s, "[REDACTED_KEY]")
	s = rePTN.ReplaceAllString(s, "[REDACTED_PTN]")
	s = reGH.ReplaceAllString(s, "[REDACTED_GH]")
	s = reAIza.ReplaceAllString(s, "[REDACTED_GOOGLE]")
	s = reAKIA.ReplaceAllString(s, "[REDACTED_AWS]")
	s = reJWT.ReplaceAllString(s, "[REDACTED_JWT]")
	if len(s) > 256 {
		s = s[:256]
	}
	return s
}

// ExtractSafeErrorCode extracts only structured upstream error type/code (never raw
// error.message, which may echo prompt PII) to preserve verifiable ZDR.
func ExtractSafeErrorCode(body []byte, status int) string {
	var env struct {
		Error struct {
			Type string `json:"type"`
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &env); err == nil {
		if env.Error.Type != "" && env.Error.Code != "" {
			return fmt.Sprintf("http_%d:%s/%s", status, env.Error.Type, env.Error.Code)
		}
		if env.Error.Type != "" {
			return fmt.Sprintf("http_%d:%s", status, env.Error.Type)
		}
		if env.Error.Code != "" {
			return fmt.Sprintf("http_%d:%s", status, env.Error.Code)
		}
	}
	return fmt.Sprintf("http_%d", status)
}

type Logger struct {
	ch          chan Event
	webhookCh   chan Event
	jsonlPath   string
	webhookURL  string
	httpClient  *http.Client
	dropped     atomic.Int64
	wg          sync.WaitGroup
	webhookWG   sync.WaitGroup
	closeOnce   sync.Once
	chMu        sync.RWMutex
	closed      bool

	mu              sync.Mutex
	requestsTotal   map[string]int64
	spendMicroTotal map[string]int64
	blocksTotal     map[string]int64
}

func NewLogger(jsonlPath, webhookURL string) *Logger {
	l := &Logger{
		ch:              make(chan Event, 4096),
		webhookCh:       make(chan Event, 256),
		jsonlPath:       jsonlPath,
		webhookURL:      strings.TrimSpace(webhookURL),
		httpClient:      &http.Client{Timeout: 5 * time.Second},
		requestsTotal:   make(map[string]int64),
		spendMicroTotal: make(map[string]int64),
		blocksTotal:     make(map[string]int64),
	}

	l.wg.Add(1)
	go l.runWriter()

	if l.webhookURL != "" {
		for i := 0; i < 4; i++ {
			l.webhookWG.Add(1)
			go l.runWebhookWorker()
		}
	}

	return l
}

// Emit enqueues an event non-blockingly. Never blocks the hot path.
func (l *Logger) Emit(ev Event) {
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	ev.ErrorSnippet = ScrubSecrets(ev.ErrorSnippet)

	// Update low-cardinality in-memory Prometheus counters synchronously (fast mutex).
	statusClass := fmt.Sprintf("%dxx", ev.Status/100)
	reqKey := fmt.Sprintf(`provider=%q,status_class=%q`, ev.Provider, statusClass)
	spendKey := fmt.Sprintf(`provider=%q`, ev.Provider)

	l.mu.Lock()
	l.requestsTotal[reqKey]++
	if ev.CostMicroUSD > 0 {
		l.spendMicroTotal[spendKey] += ev.CostMicroUSD
	}
	if ev.BlockedReason != "" {
		bKey := fmt.Sprintf(`provider=%q,reason=%q,mode=%q`, ev.Provider, ev.BlockedReason, ev.Mode)
		l.blocksTotal[bKey]++
	}
	l.mu.Unlock()

	l.chMu.RLock()
	if !l.closed {
		select {
		case l.ch <- ev:
		default:
			l.dropped.Add(1)
		}

		if l.webhookURL != "" && (ev.BlockedReason != "" || ev.WouldBlock) {
			select {
			case l.webhookCh <- ev:
			default:
				// Drop webhook on saturation; never spawn unbounded goroutines.
			}
		}
	}
	l.chMu.RUnlock()
}

func (l *Logger) runWriter() {
	defer l.wg.Done()
	var f *os.File
	if l.jsonlPath != "" {
		var err error
		f, err = os.OpenFile(l.jsonlPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			f = nil
		} else {
			defer f.Close()
		}
	}
	for ev := range l.ch {
		if f == nil {
			continue
		}
		b, err := json.Marshal(ev)
		if err != nil {
			continue
		}
		_, _ = f.Write(append(b, '\n'))
	}
}

func (l *Logger) runWebhookWorker() {
	defer l.webhookWG.Done()
	for ev := range l.webhookCh {
		b, err := json.Marshal(ev)
		if err != nil {
			continue
		}
		req, err := http.NewRequest(http.MethodPost, l.webhookURL, bytes.NewReader(b))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := l.httpClient.Do(req)
		if err == nil && resp != nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	}
}

// Close flushes pending audit records and stops background workers gracefully.
func (l *Logger) Close() {
	l.closeOnce.Do(func() {
		l.chMu.Lock()
		l.closed = true
		close(l.ch)
		close(l.webhookCh)
		l.chMu.Unlock()
		l.wg.Wait()
		l.webhookWG.Wait()
	})
}

func (l *Logger) DroppedCount() int64 {
	return l.dropped.Load()
}

// WritePrometheus writes Prometheus text exposition format with strictly bounded labels.
func (l *Logger) WritePrometheus(w io.Writer) {
	l.mu.Lock()
	defer l.mu.Unlock()

	fmt.Fprintln(w, "# HELP piton_requests_total Total proxied LLM requests.")
	fmt.Fprintln(w, "# TYPE piton_requests_total counter")
	for _, k := range sortedKeys(l.requestsTotal) {
		fmt.Fprintf(w, "piton_requests_total{%s} %d\n", k, l.requestsTotal[k])
	}

	fmt.Fprintln(w, "# HELP piton_spend_micro_usd_total Total metered spend in microUSD.")
	fmt.Fprintln(w, "# TYPE piton_spend_micro_usd_total counter")
	for _, k := range sortedKeys(l.spendMicroTotal) {
		fmt.Fprintf(w, "piton_spend_micro_usd_total{%s} %d\n", k, l.spendMicroTotal[k])
	}

	fmt.Fprintln(w, "# HELP piton_blocks_total Total budget or doom-loop triggers.")
	fmt.Fprintln(w, "# TYPE piton_blocks_total counter")
	for _, k := range sortedKeys(l.blocksTotal) {
		fmt.Fprintf(w, "piton_blocks_total{%s} %d\n", k, l.blocksTotal[k])
	}

	fmt.Fprintln(w, "# HELP piton_telemetry_dropped_total Audit events dropped due to full ring buffer.")
	fmt.Fprintln(w, "# TYPE piton_telemetry_dropped_total counter")
	fmt.Fprintf(w, "piton_telemetry_dropped_total %d\n", l.dropped.Load())
}

func sortedKeys(m map[string]int64) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
