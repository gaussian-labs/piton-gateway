package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gaussian-labs/piton-gateway/internal/audit"
	"github.com/gaussian-labs/piton-gateway/internal/auth"
	"github.com/gaussian-labs/piton-gateway/internal/budget"
	"github.com/gaussian-labs/piton-gateway/internal/config"
	"github.com/gaussian-labs/piton-gateway/internal/loop"
)

const (
	ProviderOpenAI    = "openai"
	ProviderAnthropic = "anthropic"
	maxSSELineBytes   = 64 * 1024
)

type Server struct {
	cfg     *config.Config
	auth    *auth.Authenticator
	budgets *budget.Tracker
	loops   *loop.Detector
	audit   *audit.Logger
	client  *http.Client
	sem     chan struct{}
}

func NewServer(cfg *config.Config, auditor *audit.Logger) *Server {
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   128,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 120 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
	}
	return &Server{
		cfg:     cfg,
		auth:    auth.NewAuthenticator(cfg.VirtualKeys),
		budgets: budget.NewTracker(cfg.Server.MaxTrackedRuns, time.Duration(cfg.Server.RunIdleTTLSeconds)*time.Second),
		loops:   loop.NewDetector(cfg.Server.MaxTrackedRuns, time.Duration(cfg.Server.RunIdleTTLSeconds)*time.Second),
		audit:   auditor,
		client: &http.Client{
			Transport: tr,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		sem: make(chan struct{}, cfg.Server.MaxConcurrentStreams),
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/metrics", s.handleMetrics)
	mux.HandleFunc("/openai/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		s.handleLLM(w, r, ProviderOpenAI)
	})
	mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		s.handleLLM(w, r, ProviderOpenAI)
	})
	mux.HandleFunc("/anthropic/v1/messages", func(w http.ResponseWriter, r *http.Request) {
		s.handleLLM(w, r, ProviderAnthropic)
	})
	mux.HandleFunc("/v1/messages", func(w http.ResponseWriter, r *http.Request) {
		s.handleLLM(w, r, ProviderAnthropic)
	})
	// Strict allowlist: any other path returns 404.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeJSONError(w, http.StatusNotFound, "piton_route_not_allowed", "route not allowed by piton allowlist")
	})
	return mux
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.auth.Authenticate(r); !ok {
		writeJSONError(w, http.StatusUnauthorized, "piton_unauthorized", "authentication required for /metrics")
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	s.audit.WritePrometheus(w)
}

func (s *Server) handleLLM(w http.ResponseWriter, r *http.Request, provider string) {
	start := time.Now()
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is supported")
		return
	}

	// Concurrency admission control (prevents OOM under stream bursts).
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		w.Header().Set("Retry-After", "1")
		writeJSONError(w, http.StatusServiceUnavailable, "piton_overloaded", "max_concurrent_streams reached")
		return
	}

	vk, ok := s.auth.Authenticate(r)
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "piton_unauthorized", "invalid or missing ptn_* virtual key")
		return
	}

	upstreamCfg := s.cfg.Upstreams.OpenAI
	upstreamURL := upstreamCfg.BaseURL + "/chat/completions"
	if provider == ProviderAnthropic {
		upstreamCfg = s.cfg.Upstreams.Anthropic
		upstreamURL = upstreamCfg.BaseURL + "/v1/messages"
	}
	if upstreamCfg.APIKey == "" {
		writeJSONError(w, http.StatusBadGateway, "piton_upstream_not_configured", "upstream API key env var is empty")
		return
	}

	runID := extractRunID(r)
	agentID := strings.TrimSpace(r.Header.Get("X-Piton-Agent-Id"))
	mode := vk.Mode

	// Bounded request body read for inspection (up to MaxInspectBodyBytes).
	// Gzipped bodies are decompressed within the same bound so compression cannot bypass inspection.
	var bodyReader io.Reader
	var inspectBytes []byte
	var reqModel string
	var isStream bool
	var approxInputBytes int64
	var decompressedGzip bool
	contentEnc := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))

	if contentEnc == "" || contentEnc == "identity" {
		limit := s.cfg.Server.MaxInspectBodyBytes
		buf, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "piton_read_error", "failed reading request body")
			return
		}
		if int64(len(buf)) <= limit {
			inspectBytes = buf
			approxInputBytes = int64(len(buf))
			reqModel, isStream = extractReqMeta(inspectBytes)

			// Surgical stream_options injection for OpenAI streaming calls.
			if provider == ProviderOpenAI && isStream && upstreamCfg.InjectStreamOptions != nil && *upstreamCfg.InjectStreamOptions {
				inspectBytes = maybeInjectOpenAIStreamOptions(inspectBytes)
			}
			bodyReader = bytes.NewReader(inspectBytes)
		} else {
			approxInputBytes = r.ContentLength
			if approxInputBytes < int64(len(buf)) {
				approxInputBytes = int64(len(buf))
			}
			bodyReader = io.MultiReader(bytes.NewReader(buf), r.Body)
		}
	} else if contentEnc == "gzip" {
		gz, err := gzip.NewReader(io.LimitReader(r.Body, s.cfg.Server.MaxInspectBodyBytes+1))
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "piton_invalid_gzip", "invalid gzip request body")
			return
		}
		limit := s.cfg.Server.MaxInspectBodyBytes
		buf, err := io.ReadAll(io.LimitReader(gz, limit+1))
		_ = gz.Close()
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "piton_invalid_gzip", "failed decompressing gzip request body")
			return
		}
		if int64(len(buf)) > limit {
			writeJSONError(w, http.StatusRequestEntityTooLarge, "piton_gzip_too_large", "decompressed request exceeds max_inspect_body_bytes")
			return
		}
		decompressedGzip = true
		inspectBytes = buf
		approxInputBytes = int64(len(buf))
		reqModel, isStream = extractReqMeta(inspectBytes)
		if provider == ProviderOpenAI && isStream && upstreamCfg.InjectStreamOptions != nil && *upstreamCfg.InjectStreamOptions {
			inspectBytes = maybeInjectOpenAIStreamOptions(inspectBytes)
		}
		bodyReader = bytes.NewReader(inspectBytes)
	} else {
		if mode == config.ModeEnforce {
			writeJSONError(w, http.StatusUnsupportedMediaType, "piton_unsupported_encoding", "unsupported Content-Encoding in enforce mode")
			return
		}
		approxInputBytes = r.ContentLength
		bodyReader = r.Body
	}

	// Pre-flight checks: Atomic Budget Reservation (anti-TOCTOU) + Inbound Doom-Loop Fingerprinter
	estInputTokens := approxInputBytes / 4
	if estInputTokens < 1 && approxInputBytes > 0 {
		estInputTokens = 1
	}
	var estOutputTokens int64 = 256
	if len(inspectBytes) > 0 {
		var tmp struct {
			MaxCompletionTokens int64 `json:"max_completion_tokens"`
			MaxTokens           int64 `json:"max_tokens"`
		}
		if json.Unmarshal(inspectBytes, &tmp) == nil {
			if tmp.MaxCompletionTokens > estOutputTokens {
				estOutputTokens = tmp.MaxCompletionTokens
			} else if tmp.MaxTokens > estOutputTokens {
				estOutputTokens = tmp.MaxTokens
			}
		}
	}
	estCostMicro := budget.CalculateCostMicroUSD(
		s.cfg.ResolveModelPrice(reqModel),
		budget.Usage{InputTokens: estInputTokens, OutputTokens: estOutputTokens},
	)
	budgetRes, settleBudget := s.budgets.Reserve(vk, runID, estCostMicro)
	var settled bool
	defer func() {
		if !settled {
			settleBudget(0)
		}
	}()
	loopVerdict := s.loops.InspectRequest(vk, provider, runID, inspectBytes)

	blockedReason := ""
	if !budgetRes.Allowed {
		blockedReason = budgetRes.Reason
	} else if loopVerdict.State == loop.StateBlocked || loopVerdict.State == loop.StateStopped {
		blockedReason = loopVerdict.Reason
	}

	// Pre-flight headers (protocol-correct: always safe before flushing headers/SSE).
	w.Header().Set("X-Piton-Mode", mode)
	w.Header().Set("X-Piton-Run-Spend-Usd", config.FormatMicroUSD(budgetRes.RunSpendMicroUSD))
	if budgetRes.RemainingMicroUSD >= 0 {
		w.Header().Set("X-Piton-Budget-Remaining-Usd", config.FormatMicroUSD(budgetRes.RemainingMicroUSD))
	}
	w.Header().Set("X-Piton-Loop-State", loopVerdict.State)

	if blockedReason != "" {
		if mode == config.ModeEnforce {
			msg := fmt.Sprintf("request blocked by piton (%s)", blockedReason)
			if blockedReason == "loop_detected" {
				msg = fmt.Sprintf("doom loop detected (%d identical tool calls in run %s): change strategy or stop", loopVerdict.Count, runID)
			}
			writeJSONError(w, http.StatusTooManyRequests, "piton_"+blockedReason, msg)
			s.audit.Emit(audit.Event{
				Provider:      provider,
				Route:         r.URL.Path,
				KeyID:         vk.ID,
				RunID:         runID,
				AgentID:       agentID,
				Mode:          mode,
				Model:         reqModel,
				Status:        http.StatusTooManyRequests,
				Stream:        isStream,
				Final:         true,
				LoopState:     loopVerdict.State,
				BlockedReason: blockedReason,
				OverheadMS:    time.Since(start).Milliseconds(),
			})
			return
		}
		// Shadow mode: observe-only, never block.
		w.Header().Set("X-Piton-Shadow-Would-Block", blockedReason)
	}

	// Build outbound upstream request (60-minute hard stream deadline).
	upCtx, cancel := context.WithTimeout(r.Context(), 60*time.Minute)
	defer cancel()

	upReq, err := http.NewRequestWithContext(upCtx, http.MethodPost, upstreamURL, bodyReader)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "piton_upstream_req_error", "failed creating upstream request")
		return
	}

	// Copy strictly allowlisted safe LLM API headers; strip auth, cookies, internal headers, and Accept-Encoding.
	copyAllowedRequestHeaders(upReq.Header, r.Header)
	auth.StripInboundAuth(upReq.Header)
	upReq.Header.Del("Accept-Encoding")
	upReq.Header.Del("Host")
	if decompressedGzip {
		upReq.Header.Del("Content-Encoding")
	}
	if len(inspectBytes) > 0 {
		upReq.ContentLength = int64(len(inspectBytes))
		upReq.Header.Del("Content-Length")
	}

	// Secretless egress credential injection.
	if provider == ProviderOpenAI {
		upReq.Header.Set("Authorization", "Bearer "+upstreamCfg.APIKey)
	} else {
		upReq.Header.Set("x-api-key", upstreamCfg.APIKey)
	}

	overheadMS := time.Since(start).Milliseconds()

	// Execute upstream request (0 gateway retries).
	resp, err := s.client.Do(upReq)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, context.Canceled) {
			status = 499
		}
		writeJSONError(w, status, "piton_upstream_error", "upstream request failed")
		s.audit.Emit(audit.Event{
			Provider:     provider,
			Route:        r.URL.Path,
			KeyID:        vk.ID,
			RunID:        runID,
			AgentID:      agentID,
			Mode:         mode,
			Model:        reqModel,
			Status:       status,
			Stream:       isStream,
			Final:        false,
			LoopState:    loopVerdict.State,
			WouldBlock:   blockedReason != "",
			OverheadMS:   overheadMS,
			ErrorSnippet: err.Error(),
		})
		return
	}
	defer resp.Body.Close()

	respCT := strings.ToLower(resp.Header.Get("Content-Type"))
	respIsSSE := strings.Contains(respCT, "text/event-stream")

	settled = true
	if respIsSSE {
		s.proxySSE(w, r, resp, provider, vk, runID, agentID, mode, reqModel, approxInputBytes, loopVerdict.State, blockedReason, overheadMS, settleBudget)
		return
	}
	s.proxyNonStreaming(w, r, resp, provider, vk, runID, agentID, mode, reqModel, approxInputBytes, loopVerdict.State, blockedReason, overheadMS, settleBudget)
}

func (s *Server) proxySSE(
	w http.ResponseWriter,
	r *http.Request,
	resp *http.Response,
	provider string,
	vk *config.VirtualKeyConfig,
	runID, agentID, mode, reqModel string,
	approxInputBytes int64,
	loopState, shadowReason string,
	overheadMS int64,
	settleBudget func(int64),
) {
	copyResponseHeaders(w.Header(), resp.Header)
	w.Header().Set("X-Accel-Buffering", "no")
	w.Header().Del("Content-Length")
	w.WriteHeader(resp.StatusCode)

	flusher, canFlush := w.(http.Flusher)
	if canFlush {
		flusher.Flush()
	}

	// Truly non-blocking bounded SSE tee: parser never blocks or slows client stream.
	pr, pw := io.Pipe()
	teeCh := make(chan []byte, 64)
	go func() {
		defer pw.Close()
		for chunk := range teeCh {
			if _, err := pw.Write(chunk); err != nil {
				return
			}
		}
	}()

	type parseResult struct {
		usage          budget.Usage
		model          string
		gotFinalUsage  bool
		deltaTextBytes int64
	}
	resCh := make(chan parseResult, 1)
	go func() {
		u, model, gotFinal, deltaBytes := parseSSEUsage(pr, provider)
		_ = pr.Close()
		resCh <- parseResult{
			usage:          u,
			model:          model,
			gotFinalUsage:  gotFinal,
			deltaTextBytes: deltaBytes,
		}
	}()

	buf := make([]byte, 16*1024)
	clientAborted := false
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			_, writeErr := w.Write(chunk)
			if canFlush {
				flusher.Flush()
			}
			// Non-blocking send to parser goroutine.
			cp := make([]byte, n)
			copy(cp, chunk)
			select {
			case teeCh <- cp:
			default:
			}
			if writeErr != nil {
				clientAborted = true
				break
			}
		}
		if readErr != nil {
			if readErr != io.EOF && r.Context().Err() != nil {
				clientAborted = true
			}
			break
		}
	}
	close(teeCh)
	parsed := <-resCh

	model := parsed.model
	if model == "" {
		model = reqModel
	}
	price := s.cfg.ResolveModelPrice(model)

	usage := parsed.usage
	final := parsed.gotFinalUsage && !clientAborted
	if !final && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		// Accurate mid-stream abort fallback: estimated input + extracted delta text bytes / 4.
		if usage.InputTokens == 0 && approxInputBytes > 0 {
			usage.InputTokens = approxInputBytes / 4
		}
		if usage.OutputTokens == 0 && parsed.deltaTextBytes > 0 {
			estOut := parsed.deltaTextBytes / 4
			if estOut < 1 {
				estOut = 1
			}
			usage.OutputTokens = estOut
		}
	}

	var costMicro int64
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		costMicro = budget.CalculateCostMicroUSD(price, usage)
	}
	settleBudget(costMicro)

	s.audit.Emit(audit.Event{
		Provider:     provider,
		Route:        r.URL.Path,
		KeyID:        vk.ID,
		RunID:        runID,
		AgentID:      agentID,
		Mode:         mode,
		Model:        model,
		Status:       resp.StatusCode,
		Stream:       true,
		Final:        final,
		CostMicroUSD: costMicro,
		InputTokens:  usage.InputTokens,
		CachedTokens: usage.CachedInputTokens,
		OutputTokens: usage.OutputTokens,
		LoopState:    loopState,
		WouldBlock:   shadowReason != "",
		OverheadMS:   overheadMS,
	})
}

func (s *Server) proxyNonStreaming(
	w http.ResponseWriter,
	r *http.Request,
	resp *http.Response,
	provider string,
	vk *config.VirtualKeyConfig,
	runID, agentID, mode, reqModel string,
	approxInputBytes int64,
	loopState, shadowReason string,
	overheadMS int64,
	settleBudget func(int64),
) {
	// Cap non-streaming JSON inspection to 8 MB to prevent OOM.
	const maxNonStreamInspect = 8 * 1024 * 1024
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxNonStreamInspect+1))
	if err != nil {
		settleBudget(0)
		writeJSONError(w, http.StatusBadGateway, "piton_upstream_read_error", "failed reading upstream response")
		return
	}

	var usage budget.Usage
	model := reqModel
	var costMicro int64
	var errSnippet string
	final := resp.StatusCode >= 200 && resp.StatusCode < 300

	if int64(len(body)) <= maxNonStreamInspect {
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			usage, model = parseNonStreamUsage(body, provider, reqModel)
			price := s.cfg.ResolveModelPrice(model)
			costMicro = budget.CalculateCostMicroUSD(price, usage)

			w.Header().Set("X-Piton-Cost-Usd", config.FormatMicroUSD(costMicro))
			totalIn := usage.InputTokens + usage.CachedInputTokens
			if totalIn > 0 {
				ratio := float64(usage.CachedInputTokens) / float64(totalIn)
				w.Header().Set("X-Piton-Cache-Hit-Ratio", fmt.Sprintf("%.4f", ratio))
			}
		} else {
			errSnippet = audit.ExtractSafeErrorCode(body, resp.StatusCode)
		}
	}

	copyResponseHeaders(w.Header(), resp.Header)
	w.Header().Del("Content-Length")
	w.WriteHeader(resp.StatusCode)
	written, _ := w.Write(body)
	var totalOutBytes = int64(written)
	if int64(len(body)) > maxNonStreamInspect {
		copied, _ := io.Copy(w, resp.Body)
		totalOutBytes += copied
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			final = false
			if approxInputBytes > 0 {
				usage.InputTokens = approxInputBytes / 4
			}
			usage.OutputTokens = totalOutBytes / 4
			costMicro = budget.CalculateCostMicroUSD(s.cfg.ResolveModelPrice(model), usage)
		}
	}
	settleBudget(costMicro)

	s.audit.Emit(audit.Event{
		Provider:     provider,
		Route:        r.URL.Path,
		KeyID:        vk.ID,
		RunID:        runID,
		AgentID:      agentID,
		Mode:         mode,
		Model:        model,
		Status:       resp.StatusCode,
		Stream:       false,
		Final:        final,
		CostMicroUSD: costMicro,
		InputTokens:  usage.InputTokens,
		CachedTokens: usage.CachedInputTokens,
		OutputTokens: usage.OutputTokens,
		LoopState:    loopState,
		WouldBlock:   shadowReason != "",
		OverheadMS:   overheadMS,
		ErrorSnippet: errSnippet,
	})
}

// parseSSEUsage reads SSE lines with a fixed 64 KB buffer via ReadSlice,
// draining oversized lines safely without ever failing the client stream.
func parseSSEUsage(r io.Reader, provider string) (usage budget.Usage, model string, gotFinal bool, deltaTextBytes int64) {
	br := bufio.NewReaderSize(r, maxSSELineBytes)
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			// Line exceeds 64 KB: drain remainder of this single line and continue.
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = br.ReadSlice('\n')
			}
			if err != nil {
				break
			}
			continue
		}

		trimmed := bytes.TrimSpace(line)
		if bytes.HasPrefix(trimmed, []byte("data:")) {
			payload := bytes.TrimSpace(trimmed[5:])
			if len(payload) > 0 && !bytes.Equal(payload, []byte("[DONE]")) {
				if provider == ProviderOpenAI {
					parseOpenAISSEChunk(payload, &usage, &model, &gotFinal, &deltaTextBytes)
				} else {
					parseAnthropicSSEChunk(payload, &usage, &model, &gotFinal, &deltaTextBytes)
				}
			}
		}

		if err != nil {
			break
		}
	}
	return usage, model, gotFinal, deltaTextBytes
}

func parseOpenAISSEChunk(payload []byte, u *budget.Usage, model *string, gotFinal *bool, deltaBytes *int64) {
	var chunk struct {
		Model   string `json:"model"`
		Choices []struct {
			Delta struct {
				Content string `json:"content"`
			} `json:"delta"`
		} `json:"choices"`
		Usage *struct {
			PromptTokens        int64 `json:"prompt_tokens"`
			CompletionTokens    int64 `json:"completion_tokens"`
			PromptTokensDetails *struct {
				CachedTokens int64 `json:"cached_tokens"`
			} `json:"prompt_tokens_details"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(payload, &chunk); err != nil {
		return
	}
	if chunk.Model != "" {
		*model = chunk.Model
	}
	for _, c := range chunk.Choices {
		*deltaBytes += int64(len(c.Delta.Content))
	}
	if chunk.Usage != nil {
		var cached int64
		if chunk.Usage.PromptTokensDetails != nil {
			cached = chunk.Usage.PromptTokensDetails.CachedTokens
		}
		uncached := chunk.Usage.PromptTokens - cached
		if uncached < 0 {
			uncached = 0
		}
		u.InputTokens = uncached
		u.CachedInputTokens = cached
		u.OutputTokens = chunk.Usage.CompletionTokens
		*gotFinal = true
	}
}

func parseAnthropicSSEChunk(payload []byte, u *budget.Usage, model *string, gotFinal *bool, deltaBytes *int64) {
	var ev struct {
		Type    string `json:"type"`
		Message *struct {
			Model string `json:"model"`
			Usage *struct {
				InputTokens              int64 `json:"input_tokens"`
				CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
				CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`
				OutputTokens             int64 `json:"output_tokens"`
				CacheCreation            *struct {
					Ephemeral5mInputTokens int64 `json:"ephemeral_5m_input_tokens"`
					Ephemeral1hInputTokens int64 `json:"ephemeral_1h_input_tokens"`
				} `json:"cache_creation"`
			} `json:"usage"`
		} `json:"message"`
		Delta *struct {
			Text string `json:"text"`
		} `json:"delta"`
		Usage *struct {
			OutputTokens int64 `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(payload, &ev); err != nil {
		return
	}
	switch ev.Type {
	case "message_start":
		if ev.Message != nil {
			if ev.Message.Model != "" {
				*model = ev.Message.Model
			}
			if ev.Message.Usage != nil {
				mu := ev.Message.Usage
				u.InputTokens = mu.InputTokens
				u.CachedInputTokens = mu.CacheReadInputTokens
				if mu.CacheCreation != nil && (mu.CacheCreation.Ephemeral5mInputTokens > 0 || mu.CacheCreation.Ephemeral1hInputTokens > 0) {
					u.CacheWrite5mTokens = mu.CacheCreation.Ephemeral5mInputTokens
					u.CacheWrite1hTokens = mu.CacheCreation.Ephemeral1hInputTokens
				} else {
					u.CacheWrite5mTokens = mu.CacheCreationInputTokens
				}
				if mu.OutputTokens > 0 {
					u.OutputTokens = mu.OutputTokens
				}
			}
		}
	case "content_block_delta":
		if ev.Delta != nil {
			*deltaBytes += int64(len(ev.Delta.Text))
		}
	case "message_delta":
		// Anthropic message_delta reports CUMULATIVE output_tokens: overwrite, never sum.
		if ev.Usage != nil {
			u.OutputTokens = ev.Usage.OutputTokens
			*gotFinal = true
		}
	case "message_stop":
		*gotFinal = true
	}
}

func parseNonStreamUsage(body []byte, provider, fallbackModel string) (budget.Usage, string) {
	var u budget.Usage
	model := fallbackModel
	if provider == ProviderOpenAI {
		var resp struct {
			Model string `json:"model"`
			Usage *struct {
				PromptTokens        int64 `json:"prompt_tokens"`
				CompletionTokens    int64 `json:"completion_tokens"`
				PromptTokensDetails *struct {
					CachedTokens int64 `json:"cached_tokens"`
				} `json:"prompt_tokens_details"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(body, &resp); err == nil {
			if resp.Model != "" {
				model = resp.Model
			}
			if resp.Usage != nil {
				var cached int64
				if resp.Usage.PromptTokensDetails != nil {
					cached = resp.Usage.PromptTokensDetails.CachedTokens
				}
				uncached := resp.Usage.PromptTokens - cached
				if uncached < 0 {
					uncached = 0
				}
				u.InputTokens = uncached
				u.CachedInputTokens = cached
				u.OutputTokens = resp.Usage.CompletionTokens
			}
		}
		return u, model
	}

	var resp struct {
		Model string `json:"model"`
		Usage *struct {
			InputTokens              int64 `json:"input_tokens"`
			CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
			CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`
			OutputTokens             int64 `json:"output_tokens"`
			CacheCreation            *struct {
				Ephemeral5mInputTokens int64 `json:"ephemeral_5m_input_tokens"`
				Ephemeral1hInputTokens int64 `json:"ephemeral_1h_input_tokens"`
			} `json:"cache_creation"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &resp); err == nil {
		if resp.Model != "" {
			model = resp.Model
		}
		if resp.Usage != nil {
			u.InputTokens = resp.Usage.InputTokens
			u.CachedInputTokens = resp.Usage.CacheReadInputTokens
			if resp.Usage.CacheCreation != nil && (resp.Usage.CacheCreation.Ephemeral5mInputTokens > 0 || resp.Usage.CacheCreation.Ephemeral1hInputTokens > 0) {
				u.CacheWrite5mTokens = resp.Usage.CacheCreation.Ephemeral5mInputTokens
				u.CacheWrite1hTokens = resp.Usage.CacheCreation.Ephemeral1hInputTokens
			} else {
				u.CacheWrite5mTokens = resp.Usage.CacheCreationInputTokens
			}
			u.OutputTokens = resp.Usage.OutputTokens
		}
	}
	return u, model
}

func extractRunID(r *http.Request) string {
	const maxRunIDLen = 128
	if id := strings.TrimSpace(r.Header.Get("X-Piton-Run-Id")); id != "" {
		if len(id) > maxRunIDLen {
			return id[:maxRunIDLen]
		}
		return id
	}
	// W3C traceparent fallback: "00-<trace-id>-<span-id>-<flags>"
	if tp := strings.TrimSpace(r.Header.Get("traceparent")); tp != "" {
		parts := strings.Split(tp, "-")
		if len(parts) >= 2 && len(parts[1]) == 32 {
			return parts[1]
		}
	}
	return "__default__"
}

func extractReqMeta(body []byte) (model string, stream bool) {
	var meta struct {
		Model  string `json:"model"`
		Stream bool   `json:"stream"`
	}
	_ = json.Unmarshal(body, &meta)
	return meta.Model, meta.Stream
}

// maybeInjectOpenAIStreamOptions enforces stream_options.include_usage=true
// (even if the client sent include_usage: false), preserving all other top-level JSON fields.
func maybeInjectOpenAIStreamOptions(body []byte) []byte {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		return body
	}
	if rawOpts, exists := top["stream_options"]; exists {
		var opts map[string]any
		if err := json.Unmarshal(rawOpts, &opts); err == nil && opts != nil {
			if inc, ok := opts["include_usage"].(bool); ok && inc {
				return body
			}
			opts["include_usage"] = true
			if b, err := json.Marshal(opts); err == nil {
				top["stream_options"] = b
				if out, err := json.Marshal(top); err == nil {
					return out
				}
			}
		}
	}
	top["stream_options"] = json.RawMessage(`{"include_usage":true}`)
	out, err := json.Marshal(top)
	if err != nil {
		return body
	}
	return out
}

var allowedUpstreamHeaders = map[string]bool{
	"content-type":      true,
	"accept":            true,
	"user-agent":        true,
	"anthropic-version": true,
	"anthropic-beta":    true,
	"openai-beta":       true,
	"idempotency-key":   true,
	"x-request-id":      true,
}

func copyAllowedRequestHeaders(dst, src http.Header) {
	for k, vals := range src {
		if !allowedUpstreamHeaders[strings.ToLower(k)] {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func copyResponseHeaders(dst, src http.Header) {
	for k, vals := range src {
		if strings.EqualFold(k, "Transfer-Encoding") || strings.EqualFold(k, "Connection") {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func writeJSONError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{
			"type":    "piton_error",
			"code":    code,
			"message": message,
		},
	})
}
