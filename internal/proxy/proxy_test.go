package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gaussian-labs/piton-gateway/internal/audit"
	"github.com/gaussian-labs/piton-gateway/internal/config"
)

func testConfig(openaiURL, anthropicURL, mode, auditPath string) (*config.Config, string) {
	plainKey := "ptn_test_0123456789abcdef0123456789abcdef"
	sum := sha256.Sum256([]byte(plainKey))
	hashHex := hex.EncodeToString(sum[:])

	inject := true
	cfg := &config.Config{
		Server: config.ServerConfig{
			Listen:               "127.0.0.1:0",
			Mode:                 mode,
			MaxConcurrentStreams: 64,
			MaxInspectBodyBytes:  2 * 1024 * 1024,
			MaxTrackedRuns:       1000,
			RunIdleTTLSeconds:    3600,
		},
		Upstreams: config.UpstreamsConfig{
			OpenAI: config.UpstreamConfig{
				BaseURL:             openaiURL,
				APIKey:              "sk-real-openai-secret-99999999999999999999",
				InjectStreamOptions: &inject,
			},
			Anthropic: config.UpstreamConfig{
				BaseURL: anthropicURL,
				APIKey:  "sk-ant-real-anthropic-secret-9999999999999",
			},
		},
		VirtualKeys: []config.VirtualKeyConfig{
			{
				ID:                  "test-agent",
				KeySHA256:           hashHex,
				Mode:                mode,
				DailyBudgetUSD:      10.0,
				DefaultRunBudgetUSD: 0.05, // $0.05 run budget for easy testing
				MaxStepsPerRun:      20,
				LoopWarnAt:          2,
				LoopBlockAt:         3,
				LoopStopAt:          5,
			},
		},
		Audit: config.AuditConfig{
			JSONLPath: auditPath,
		},
	}
	if err := cfg.ApplyDefaultsAndValidate(); err != nil {
		panic(err)
	}
	return cfg, plainKey
}

func TestSecretlessEgressAndHeaderStripping(t *testing.T) {
	var gotOpenAIAuth, gotOpenAIAcceptEnc, gotOpenAIXAPIKey string
	openaiMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotOpenAIAuth = r.Header.Get("Authorization")
		gotOpenAIAcceptEnc = r.Header.Get("Accept-Encoding")
		gotOpenAIXAPIKey = r.Header.Get("x-api-key")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"1","model":"gpt-4o","usage":{"prompt_tokens":1000,"completion_tokens":500,"prompt_tokens_details":{"cached_tokens":400}}}`))
	}))
	defer openaiMock.Close()

	var gotAnthropicAuth, gotAnthropicXKey, gotAnthropicBeta string
	anthropicMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAnthropicAuth = r.Header.Get("Authorization")
		gotAnthropicXKey = r.Header.Get("x-api-key")
		gotAnthropicBeta = r.Header.Get("anthropic-beta")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"msg_1","model":"claude-sonnet-4-20250514","usage":{"input_tokens":1000,"cache_read_input_tokens":2000,"cache_creation":{"ephemeral_5m_input_tokens":500,"ephemeral_1h_input_tokens":500},"output_tokens":400}}`))
	}))
	defer anthropicMock.Close()

	cfg, plainKey := testConfig(openaiMock.URL, anthropicMock.URL, config.ModeEnforce, "")
	auditor := audit.NewLogger("", "")
	defer auditor.Close()
	gw := httptest.NewServer(NewServer(cfg, auditor).Handler())
	defer gw.Close()

	// 1. OpenAI via Authorization: Bearer
	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/openai/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Authorization", "Bearer "+plainKey)
	req.Header.Set("x-api-key", "should-be-stripped")
	req.Header.Set("Accept-Encoding", "gzip, br")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("openai request failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if gotOpenAIAuth != "Bearer sk-real-openai-secret-99999999999999999999" {
		t.Fatalf("expected real openai secret, got %q", gotOpenAIAuth)
	}
	if gotOpenAIXAPIKey != "" {
		t.Fatalf("expected x-api-key stripped, got %q", gotOpenAIXAPIKey)
	}
	if gotOpenAIAcceptEnc != "" && gotOpenAIAcceptEnc != "gzip" {
		t.Fatalf("unexpected Accept-Encoding: %q", gotOpenAIAcceptEnc)
	}
	if resp.Header.Get("X-Piton-Cost-Usd") == "" || resp.Header.Get("X-Piton-Cache-Hit-Ratio") != "0.4000" {
		t.Fatalf("expected cost and cache ratio headers, got cost=%q ratio=%q", resp.Header.Get("X-Piton-Cost-Usd"), resp.Header.Get("X-Piton-Cache-Hit-Ratio"))
	}

	// 2. Anthropic via native x-api-key
	req2, _ := http.NewRequest(http.MethodPost, gw.URL+"/anthropic/v1/messages", strings.NewReader(`{"model":"claude-sonnet-4-20250514","messages":[{"role":"user","content":"hi"}]}`))
	req2.Header.Set("x-api-key", plainKey)
	req2.Header.Set("anthropic-beta", "prompt-caching-2024-07-31")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("anthropic request failed: %v", err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", resp2.StatusCode)
	}
	if gotAnthropicXKey != "sk-ant-real-anthropic-secret-9999999999999" {
		t.Fatalf("expected real anthropic key, got %q", gotAnthropicXKey)
	}
	if gotAnthropicAuth != "" {
		t.Fatalf("expected Authorization empty on anthropic upstream, got %q", gotAnthropicAuth)
	}
	if gotAnthropicBeta != "prompt-caching-2024-07-31" {
		t.Fatalf("expected anthropic-beta preserved, got %q", gotAnthropicBeta)
	}
}

func TestStrictRouteAllowlist(t *testing.T) {
	cfg, plainKey := testConfig("http://127.0.0.1:1", "http://127.0.0.1:1", config.ModeEnforce, "")
	auditor := audit.NewLogger("", "")
	defer auditor.Close()
	gw := httptest.NewServer(NewServer(cfg, auditor).Handler())
	defer gw.Close()

	for _, path := range []string{"/openai/v1/files", "/openai/v1/batches", "/anthropic/v1/complete", "/admin"} {
		req, _ := http.NewRequest(http.MethodPost, gw.URL+path, strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+plainKey)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("req %s failed: %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("path %s: expected 404, got %d", path, resp.StatusCode)
		}
	}
}

func TestPassThroughFidelityAndStreamOptionsInjection(t *testing.T) {
	var receivedBody map[string]any
	openaiMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &receivedBody)
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		fmt.Fprint(w, "data: {\"id\":\"1\",\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\n")
		flusher.Flush()
		fmt.Fprint(w, "data: {\"id\":\"1\",\"model\":\"gpt-4o\",\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":20}}\n\n")
		flusher.Flush()
		fmt.Fprint(w, "data: [DONE]\n\n")
		flusher.Flush()
	}))
	defer openaiMock.Close()

	cfg, plainKey := testConfig(openaiMock.URL, "http://127.0.0.1:1", config.ModeEnforce, "")
	auditor := audit.NewLogger("", "")
	defer auditor.Close()
	gw := httptest.NewServer(NewServer(cfg, auditor).Handler())
	defer gw.Close()

	payload := `{"model":"gpt-4o","stream":true,"store":false,"prompt_cache_key":"pk-123","structured_outputs":{"json":true},"messages":[{"role":"system","content":"sys1"},{"role":"user","content":"u1"},{"role":"system","content":"mid-conv-sys"}]}`
	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/openai/v1/chat/completions", strings.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+plainKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)

	if resp.Header.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("expected X-Accel-Buffering: no")
	}
	if receivedBody["store"] != false {
		t.Fatalf("store: false was dropped or mutated: %#v", receivedBody["store"])
	}
	if receivedBody["prompt_cache_key"] != "pk-123" {
		t.Fatalf("prompt_cache_key was dropped: %#v", receivedBody["prompt_cache_key"])
	}
	if receivedBody["structured_outputs"] == nil {
		t.Fatalf("vLLM structured_outputs field was dropped")
	}
	so, ok := receivedBody["stream_options"].(map[string]any)
	if !ok || so["include_usage"] != true {
		t.Fatalf("expected stream_options.include_usage=true injected, got %#v", receivedBody["stream_options"])
	}
}

func TestSSEOversizedLineDoesNotBreakStreamOrBilling(t *testing.T) {
	hugeText := strings.Repeat("a", 80*1024) // > 64 KB SSE line
	openaiMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		fmt.Fprintf(w, "data: {\"id\":\"1\",\"model\":\"gpt-4o\",\"choices\":[{\"delta\":{\"content\":%q}}]}\n\n", hugeText)
		flusher.Flush()
		fmt.Fprint(w, "data: {\"id\":\"1\",\"model\":\"gpt-4o\",\"choices\":[],\"usage\":{\"prompt_tokens\":10000,\"completion_tokens\":2000}}\n\n")
		flusher.Flush()
		fmt.Fprint(w, "data: [DONE]\n\n")
		flusher.Flush()
	}))
	defer openaiMock.Close()

	cfg, plainKey := testConfig(openaiMock.URL, "http://127.0.0.1:1", config.ModeEnforce, "")
	auditor := audit.NewLogger("", "")
	defer auditor.Close()
	srv := NewServer(cfg, auditor)
	gw := httptest.NewServer(srv.Handler())
	defer gw.Close()

	start := time.Now()
	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/openai/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Authorization", "Bearer "+plainKey)
	req.Header.Set("X-Piton-Run-Id", "run-oversize")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("req failed: %v", err)
	}
	defer resp.Body.Close()
	firstByteLatency := time.Since(start)
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("stream read failed: %v", err)
	}
	if !bytes.Contains(body, []byte(hugeText)) {
		t.Fatalf("client stream did not receive full oversized 80KB SSE frame")
	}
	if firstByteLatency > 500*time.Millisecond {
		t.Fatalf("unexpectedly slow first byte: %v", firstByteLatency)
	}

	// Verify final usage was still captured after draining the >64KB line:
	// gpt-4o: 10,000 in ($0.025 = 25,000 uUSD) + 2,000 out ($0.020 = 20,000 uUSD) = 45,000 uUSD.
	chk := srv.budgets.Check(&cfg.VirtualKeys[0], "run-oversize")
	if chk.RunSpendMicroUSD != 45_000 {
		t.Fatalf("expected 45000 microUSD billed after oversized SSE line, got %d", chk.RunSpendMicroUSD)
	}
}

func TestDoomLoopBreakerEnforceAndShadowMode(t *testing.T) {
	var upstreamHits atomic.Int32
	openaiMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"1","model":"gpt-4o-mini","usage":{"prompt_tokens":100,"completion_tokens":10}}`))
	}))
	defer openaiMock.Close()

	// Part A: Enforce mode
	cfg, plainKey := testConfig(openaiMock.URL, "http://127.0.0.1:1", config.ModeEnforce, "")
	auditor := audit.NewLogger("", "")
	defer auditor.Close()
	gw := httptest.NewServer(NewServer(cfg, auditor).Handler())
	defer gw.Close()

	sendTurn := func(baseURL, runID string, turn int) *http.Response {
		// Different volatile timestamp/uuid each turn — fingerprinter must strip them!
		body := fmt.Sprintf(`{"model":"gpt-4o-mini","messages":[{"role":"assistant","tool_calls":[{"id":"c%d","type":"function","function":{"name":"search_db","arguments":"{\"query\":\"SELECT *\",\"timestamp\":%d,\"uuid\":\"u-%d\"}"}}]}]}`, turn, 1700000000+turn, turn)
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/openai/v1/chat/completions", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+plainKey)
		req.Header.Set("X-Piton-Run-Id", runID)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("turn %d failed: %v", turn, err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp
	}

	r1 := sendTurn(gw.URL, "run-loop-1", 1)
	if r1.StatusCode != 200 || r1.Header.Get("X-Piton-Loop-State") != "ok" {
		t.Fatalf("turn 1: expected 200/ok, got %d/%s", r1.StatusCode, r1.Header.Get("X-Piton-Loop-State"))
	}
	r2 := sendTurn(gw.URL, "run-loop-1", 2)
	if r2.StatusCode != 200 || r2.Header.Get("X-Piton-Loop-State") != "warn" {
		t.Fatalf("turn 2: expected 200/warn, got %d/%s", r2.StatusCode, r2.Header.Get("X-Piton-Loop-State"))
	}
	r3 := sendTurn(gw.URL, "run-loop-1", 3)
	if r3.StatusCode != 429 || r3.Header.Get("X-Piton-Loop-State") != "blocked" {
		t.Fatalf("turn 3: expected 429/blocked, got %d/%s", r3.StatusCode, r3.Header.Get("X-Piton-Loop-State"))
	}
	if upstreamHits.Load() != 2 {
		t.Fatalf("expected exactly 2 upstream hits (turn 3 blocked pre-flight), got %d", upstreamHits.Load())
	}

	// Part B: Shadow mode never blocks
	upstreamHits.Store(0)
	cfgShadow, _ := testConfig(openaiMock.URL, "http://127.0.0.1:1", config.ModeShadow, "")
	auditor2 := audit.NewLogger("", "")
	defer auditor2.Close()
	gwShadow := httptest.NewServer(NewServer(cfgShadow, auditor2).Handler())
	defer gwShadow.Close()

	_ = sendTurn(gwShadow.URL, "run-shadow-1", 1)
	_ = sendTurn(gwShadow.URL, "run-shadow-1", 2)
	rs3 := sendTurn(gwShadow.URL, "run-shadow-1", 3)
	if rs3.StatusCode != 200 || rs3.Header.Get("X-Piton-Shadow-Would-Block") != "loop_detected" {
		t.Fatalf("shadow turn 3: expected 200 + X-Piton-Shadow-Would-Block=loop_detected, got %d / %q", rs3.StatusCode, rs3.Header.Get("X-Piton-Shadow-Would-Block"))
	}
	if upstreamHits.Load() != 3 {
		t.Fatalf("shadow mode should forward all 3 requests, got %d", upstreamHits.Load())
	}
}

func TestRunBudgetCapAndMidStreamAbortBilling(t *testing.T) {
	// Mock Anthropic stream that pauses after sending partial text so client can abort mid-stream.
	anthropicMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		fmt.Fprint(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-sonnet-4\",\"usage\":{\"input_tokens\":20000,\"output_tokens\":0}}}\n\n")
		flusher.Flush()
		fmt.Fprint(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"hello world this is partial streamed output text\"}}\n\n")
		flusher.Flush()
		// Wait until client disconnects
		<-r.Context().Done()
	}))
	defer anthropicMock.Close()

	cfg, plainKey := testConfig("http://127.0.0.1:1", anthropicMock.URL, config.ModeEnforce, "")
	auditor := audit.NewLogger("", "")
	defer auditor.Close()
	srv := NewServer(cfg, auditor)
	gw := httptest.NewServer(srv.Handler())
	defer gw.Close()

	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, gw.URL+"/anthropic/v1/messages", strings.NewReader(`{"model":"claude-sonnet-4","stream":true,"messages":[{"role":"user","content":"go"}]}`))
	req.Header.Set("x-api-key", plainKey)
	req.Header.Set("X-Piton-Run-Id", "run-abort-1")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("stream start failed: %v", err)
	}
	buf := make([]byte, 512)
	_, _ = resp.Body.Read(buf)
	cancel() // Mid-stream client abort!
	_ = resp.Body.Close()

	// Wait briefly for server handler goroutine to commit abort spend.
	time.Sleep(100 * time.Millisecond)

	// 20,000 input tokens on claude-sonnet-4 ($3/1M) = 60,000 uUSD ($0.06) > $0.05 run budget!
	chk := srv.budgets.Check(&cfg.VirtualKeys[0], "run-abort-1")
	if chk.RunSpendMicroUSD < 60_000 {
		t.Fatalf("expected >= 60000 microUSD committed on mid-stream abort, got %d", chk.RunSpendMicroUSD)
	}
	if chk.Allowed || chk.Reason != "run_budget_exceeded" {
		t.Fatalf("expected run_budget_exceeded after $0.06 spend on $0.05 cap, got allowed=%v reason=%q", chk.Allowed, chk.Reason)
	}
}

func TestZDRAnd540CharGitHubTokenScrubbing(t *testing.T) {
	tmpDir := t.TempDir()
	auditPath := filepath.Join(tmpDir, "audit.jsonl")
	ghToken540 := "ghs_" + strings.Repeat("Ab12Cd34Ef56", 45) // 544 chars

	openaiMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, `{"error":{"message":"upstream leaked %s and sk-ant-secret1234567890abcdef"}}`, ghToken540)
	}))
	defer openaiMock.Close()

	cfg, plainKey := testConfig(openaiMock.URL, "http://127.0.0.1:1", config.ModeEnforce, auditPath)
	auditor := audit.NewLogger(auditPath, "")
	gw := httptest.NewServer(NewServer(cfg, auditor).Handler())
	defer gw.Close()

	secretPrompt := "TOP_SECRET_CUSTOMER_SSN_999_88_7777"
	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/openai/v1/chat/completions", strings.NewReader(fmt.Sprintf(`{"model":"gpt-4o","messages":[{"role":"user","content":%q}]}`, secretPrompt)))
	req.Header.Set("Authorization", "Bearer "+plainKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("req failed: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	auditor.Close() // Flush audit.jsonl

	rawAudit, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit.jsonl: %v", err)
	}
	content := string(rawAudit)
	if strings.Contains(content, secretPrompt) {
		t.Fatalf("ZDR violation: prompt text found in audit.jsonl!")
	}
	if strings.Contains(content, ghToken540) || strings.Contains(content, "sk-ant-secret") {
		t.Fatalf("secret leak: raw 540-char ghs_* or sk-ant-* token found in audit.jsonl: %s", content)
	}
	if !strings.Contains(content, `"error_snippet":"http_400"`) {
		t.Fatalf("expected structured ZDR error_snippet http_400, got: %s", content)
	}
	scrubbed := audit.ScrubSecrets(fmt.Sprintf("leaked %s and sk-ant-secret1234567890abcdef and AIzaSyDummyKey12345678901234567890123", ghToken540))
	if !strings.Contains(scrubbed, "[REDACTED_GH]") || !strings.Contains(scrubbed, "[REDACTED_GOOGLE]") {
		t.Fatalf("expected ScrubSecrets to redact ghs_* and AIza*, got: %s", scrubbed)
	}
	// Closing auditor and emitting afterwards must never panic.
	auditor.Emit(audit.Event{Provider: "openai", Status: 200})
}

func TestV020HardeningMetricsAuthRedirectAliasAndLoopBypassClosure(t *testing.T) {
	var sawIncludeUsageTrue atomic.Bool
	var redirectTargetHit atomic.Bool

	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer redirectTarget.Close()

	openaiMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" || r.Header.Get("X-Piton-Run-Id") != "" {
			t.Errorf("unexpected leaked internal/cookie header upstream")
		}
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), `"include_usage":true`) {
			sawIncludeUsageTrue.Store(true)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"1","model":"gpt-4o-mini","usage":{"prompt_tokens":100,"completion_tokens":50}}`))
	}))
	defer openaiMock.Close()

	anthropicMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTarget.URL, http.StatusFound)
	}))
	defer anthropicMock.Close()

	cfg, plainKey := testConfig(openaiMock.URL, anthropicMock.URL, config.ModeEnforce, "")
	auditor := audit.NewLogger("", "")
	defer auditor.Close()
	gw := httptest.NewServer(NewServer(cfg, auditor).Handler())
	defer gw.Close()

	// 1. /metrics requires auth
	mResp, err := http.Get(gw.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	_ = mResp.Body.Close()
	if mResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /metrics, got %d", mResp.StatusCode)
	}

	mAuthReq, _ := http.NewRequest(http.MethodGet, gw.URL+"/metrics", nil)
	mAuthReq.Header.Set("Authorization", "Bearer "+plainKey)
	mAuthResp, err := http.DefaultClient.Do(mAuthReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = mAuthResp.Body.Close()
	if mAuthResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on authenticated /metrics, got %d", mAuthResp.StatusCode)
	}

	// 2. CheckRedirect disabled on Anthropic (no x-api-key leak across 302)
	noRedirectClient := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	aReq, _ := http.NewRequest(http.MethodPost, gw.URL+"/anthropic/v1/messages", strings.NewReader(`{"model":"claude-sonnet-4","messages":[{"role":"user","content":"hi"}]}`))
	aReq.Header.Set("x-api-key", plainKey)
	aResp, err := noRedirectClient.Do(aReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = aResp.Body.Close()
	if aResp.StatusCode != http.StatusFound || redirectTargetHit.Load() {
		t.Fatalf("expected 302 returned without gateway following redirect, got status=%d hit=%v", aResp.StatusCode, redirectTargetHit.Load())
	}

	// 3. stream_options: {"include_usage": false} forced to true + /v1/chat/completions alias
	sReq, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o-mini","stream":true,"stream_options":{"include_usage":false},"messages":[{"role":"user","content":"stream"}]}`))
	sReq.Header.Set("Authorization", "Bearer "+plainKey)
	sReq.Header.Set("Cookie", "session=secret")
	sReq.Header.Set("X-Piton-Run-Id", "stream-check")
	sResp, err := http.DefaultClient.Do(sReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = sResp.Body.Close()
	if !sawIncludeUsageTrue.Load() {
		t.Fatalf("expected include_usage:false to be overridden to true")
	}

	// 4. Omitting X-Piton-Run-Id no longer bypasses prompt-retry loop detection
	for i := 1; i <= 3; i++ {
		lReq, _ := http.NewRequest(http.MethodPost, gw.URL+"/v1/chat/completions", strings.NewReader(`{"model":"gpt-4o-mini","messages":[{"role":"user","content":"same prompt loop"}]}`))
		lReq.Header.Set("Authorization", "Bearer "+plainKey)
		lResp, err := http.DefaultClient.Do(lReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = lResp.Body.Close()
		if i < 3 && lResp.StatusCode != http.StatusOK {
			t.Fatalf("step %d expected 200, got %d", i, lResp.StatusCode)
		}
		if i == 3 && lResp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("step 3 expected 429 loop block without X-Piton-Run-Id, got %d", lResp.StatusCode)
		}
	}
}
