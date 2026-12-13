package loop

import (
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gaussian-labs/piton-gateway/internal/config"
)

const (
	StateOK      = "ok"
	StateWarn    = "warn"
	StateBlocked = "blocked"
	StateStopped = "stopped"
)

var volatileKeys = map[string]struct{}{
	"timestamp":  {},
	"ts":         {},
	"request_id": {},
	"uuid":       {},
	"nonce":      {},
	"created_at": {},
}

type runLoopEntry struct {
	runKey       string
	steps        int
	counts       map[string]int
	ring         []string
	stoppedUntil time.Time
	lastSeen     time.Time
}

type keyLoopLRU struct {
	lruList *list.List
	runs    map[string]*list.Element
}

type Detector struct {
	mu            sync.Mutex
	maxRunsPerKey int
	idleTTL       time.Duration
	keyRuns       map[string]*keyLoopLRU
	nowFunc       func() time.Time
}

func NewDetector(maxRuns int, idleTTL time.Duration) *Detector {
	if maxRuns <= 0 {
		maxRuns = 10_000
	}
	if idleTTL <= 0 {
		idleTTL = time.Hour
	}
	return &Detector{
		maxRunsPerKey: maxRuns,
		idleTTL:       idleTTL,
		keyRuns:       make(map[string]*keyLoopLRU),
		nowFunc:       time.Now,
	}
}

type Verdict struct {
	State  string // ok, warn, blocked, stopped
	Reason string // empty, loop_detected, max_steps_exceeded, run_hard_stopped
	Count  int
	Steps  int
}

// InspectRequest inspects the inbound LLM request's trailing assistant tool-call block
// (or trailing user prompt fallback) synchronously before forwarding upstream.
func (d *Detector) InspectRequest(vk *config.VirtualKeyConfig, provider, runID string, body []byte) Verdict {
	if runID == "" {
		runID = "__default__"
	}

	fp := ExtractTrailingToolFingerprint(provider, body)

	d.mu.Lock()
	defer d.mu.Unlock()

	now := d.nowFunc().UTC()
	kl, ok := d.keyRuns[vk.ID]
	if !ok {
		kl = &keyLoopLRU{
			lruList: list.New(),
			runs:    make(map[string]*list.Element),
		}
		d.keyRuns[vk.ID] = kl
	}

	var ent *runLoopEntry
	if el, ok := kl.runs[runID]; ok {
		ent = el.Value.(*runLoopEntry)
		if now.Sub(ent.lastSeen) > d.idleTTL {
			ent.steps = 0
			ent.counts = make(map[string]int)
			ent.ring = ent.ring[:0]
			ent.stoppedUntil = time.Time{}
		}
		ent.lastSeen = now
		kl.lruList.MoveToFront(el)
	} else {
		ent = &runLoopEntry{
			runKey:   runID,
			counts:   make(map[string]int),
			ring:     make([]string, 0, 64),
			lastSeen: now,
		}
		el := kl.lruList.PushFront(ent)
		kl.runs[runID] = el
		d.evictLocked(kl)
	}

	if !ent.stoppedUntil.IsZero() && now.Before(ent.stoppedUntil) {
		return Verdict{State: StateStopped, Reason: "run_hard_stopped", Steps: ent.steps}
	}

	ent.steps++
	if vk.MaxStepsPerRun > 0 && ent.steps > vk.MaxStepsPerRun {
		ent.stoppedUntil = now.Add(15 * time.Minute)
		return Verdict{State: StateStopped, Reason: "max_steps_exceeded", Steps: ent.steps}
	}

	if fp == "" {
		return Verdict{State: StateOK, Steps: ent.steps}
	}

	// Bounded 64-entry ring buffer per run
	if len(ent.ring) >= 64 {
		oldest := ent.ring[0]
		ent.ring = ent.ring[1:]
		if ent.counts[oldest] <= 1 {
			delete(ent.counts, oldest)
		} else {
			ent.counts[oldest]--
		}
	}
	ent.ring = append(ent.ring, fp)
	ent.counts[fp]++
	cnt := ent.counts[fp]

	if cnt >= vk.LoopStopAt {
		ent.stoppedUntil = now.Add(15 * time.Minute)
		return Verdict{State: StateStopped, Reason: "loop_detected", Count: cnt, Steps: ent.steps}
	}
	if cnt >= vk.LoopBlockAt {
		return Verdict{State: StateBlocked, Reason: "loop_detected", Count: cnt, Steps: ent.steps}
	}
	if cnt >= vk.LoopWarnAt {
		return Verdict{State: StateWarn, Count: cnt, Steps: ent.steps}
	}
	return Verdict{State: StateOK, Count: cnt, Steps: ent.steps}
}

func (d *Detector) evictLocked(kl *keyLoopLRU) {
	for kl.lruList.Len() > d.maxRunsPerKey {
		back := kl.lruList.Back()
		if back == nil {
			break
		}
		ent := back.Value.(*runLoopEntry)
		kl.lruList.Remove(back)
		delete(kl.runs, ent.runKey)
	}
}

type genericReq struct {
	Messages []json.RawMessage `json:"messages"`
}

type genericMsg struct {
	Role      string            `json:"role"`
	ToolCalls []openaiToolCall  `json:"tool_calls"`
	Content   json.RawMessage   `json:"content"`
}

type openaiToolCall struct {
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type anthropicBlock struct {
	Type  string          `json:"type"`
	Name  string          `json:"name"`
	Input json.RawMessage `json:"input"`
}

// ExtractTrailingToolFingerprint finds the most recent assistant message with tool calls
// in the inbound messages array and returns a canonical SHA-256 hash.
func ExtractTrailingToolFingerprint(provider string, body []byte) string {
	if len(body) == 0 {
		return ""
	}
	var req genericReq
	if err := json.Unmarshal(body, &req); err != nil || len(req.Messages) == 0 {
		return ""
	}

	// Walk backwards to find the most recent assistant message.
	for i := len(req.Messages) - 1; i >= 0; i-- {
		var m genericMsg
		if err := json.Unmarshal(req.Messages[i], &m); err != nil {
			continue
		}
		if m.Role != "assistant" {
			continue
		}

		var sigParts []string
		if provider == "openai" && len(m.ToolCalls) > 0 {
			for _, tc := range m.ToolCalls {
				if tc.Function.Name == "" {
					continue
				}
				sigParts = append(sigParts, tc.Function.Name+":"+canonicalizeJSON([]byte(tc.Function.Arguments)))
			}
		} else if provider == "anthropic" && len(m.Content) > 0 && m.Content[0] == '[' {
			var blocks []anthropicBlock
			if err := json.Unmarshal(m.Content, &blocks); err == nil {
				for _, b := range blocks {
					if b.Type == "tool_use" && b.Name != "" {
						sigParts = append(sigParts, b.Name+":"+canonicalizeJSON(b.Input))
					}
				}
			}
		}

		if len(sigParts) == 0 {
			return ""
		}
		sort.Strings(sigParts)
		sum := sha256.Sum256([]byte(strings.Join(sigParts, "|")))
		return hex.EncodeToString(sum[:])
	}
	// Fallback: hash trailing user prompt if no assistant tool call was found (catches prompt-retry loops).
	for i := len(req.Messages) - 1; i >= 0; i-- {
		var m genericMsg
		if err := json.Unmarshal(req.Messages[i], &m); err != nil {
			continue
		}
		if m.Role == "user" && len(m.Content) > 0 {
			norm := strings.ToLower(strings.TrimSpace(string(m.Content)))
			sum := sha256.Sum256([]byte("user:" + norm))
			return hex.EncodeToString(sum[:])
		}
	}
	return ""
}

func canonicalizeJSON(raw []byte) string {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return strings.TrimSpace(string(raw))
	}
	cleaned := stripVolatile(v)
	b, err := json.Marshal(cleaned)
	if err != nil {
		return strings.TrimSpace(string(raw))
	}
	return string(b)
}

func stripVolatile(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if _, drop := volatileKeys[strings.ToLower(k)]; drop {
				continue
			}
			out[k] = stripVolatile(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = stripVolatile(val)
		}
		return out
	default:
		return v
	}
}
