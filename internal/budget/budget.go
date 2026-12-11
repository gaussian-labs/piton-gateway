package budget

import (
	"container/list"
	"sync"
	"time"

	"github.com/gaussian-labs/piton-gateway/internal/config"
)

type Usage struct {
	InputTokens        int64
	CachedInputTokens  int64
	CacheWrite5mTokens int64
	CacheWrite1hTokens int64
	OutputTokens       int64
}

// CalculateCostMicroUSD computes exact int64 microUSD for a given model price and normalized Usage.
// Note: InputTokens must be UNCACHED input tokens only.
func CalculateCostMicroUSD(price config.ModelPrice, u Usage) int64 {
	var total int64
	total += (u.InputTokens * price.InputPer1M) / 1_000_000
	total += (u.CachedInputTokens * price.CachedInputPer1M) / 1_000_000
	w5 := price.CacheWrite5m1M
	if w5 == 0 {
		w5 = (price.InputPer1M * 5) / 4 // 1.25x fallback
	}
	w1 := price.CacheWrite1h1M
	if w1 == 0 {
		w1 = price.InputPer1M * 2 // 2.0x fallback
	}
	total += (u.CacheWrite5mTokens * w5) / 1_000_000
	total += (u.CacheWrite1hTokens * w1) / 1_000_000
	total += (u.OutputTokens * price.OutputPer1M) / 1_000_000
	// Ensure non-zero token usage bills at least 1 microUSD when rates > 0.
	if total == 0 && (u.InputTokens+u.CachedInputTokens+u.CacheWrite5mTokens+u.CacheWrite1hTokens+u.OutputTokens) > 0 && price.InputPer1M > 0 {
		return 1
	}
	return total
}

type runEntry struct {
	runKey     string
	spendMicro int64
	lastSeen   time.Time
}

type dailyBucket struct {
	dayUTC     string
	spendMicro int64
}

type Tracker struct {
	mu       sync.Mutex
	maxRuns  int
	idleTTL  time.Duration
	lruList  *list.List
	runs     map[string]*list.Element
	daily    map[string]*dailyBucket
	nowFunc  func() time.Time
}

func NewTracker(maxRuns int, idleTTL time.Duration) *Tracker {
	if maxRuns <= 0 {
		maxRuns = 10_000
	}
	if idleTTL <= 0 {
		idleTTL = time.Hour
	}
	return &Tracker{
		maxRuns: maxRuns,
		idleTTL: idleTTL,
		lruList: list.New(),
		runs:    make(map[string]*list.Element),
		daily:   make(map[string]*dailyBucket),
		nowFunc: time.Now,
	}
}

type CheckResult struct {
	Allowed            bool
	Reason             string
	RunSpendMicroUSD   int64
	DailySpendMicroUSD int64
	RemainingMicroUSD  int64 // min remaining across active limits (-1 if unlimited)
}

func (t *Tracker) Check(vk *config.VirtualKeyConfig, runID string) CheckResult {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.nowFunc().UTC()
	day := now.Format("2006-01-02")

	var dailySpend int64
	if b, ok := t.daily[vk.ID]; ok && b.dayUTC == day {
		dailySpend = b.spendMicro
	}

	var runSpend int64
	if runID != "" {
		rk := vk.ID + ":" + runID
		if el, ok := t.runs[rk]; ok {
			ent := el.Value.(*runEntry)
			if now.Sub(ent.lastSeen) > t.idleTTL {
				t.lruList.Remove(el)
				delete(t.runs, rk)
			} else {
				ent.lastSeen = now
				t.lruList.MoveToFront(el)
				runSpend = ent.spendMicro
			}
		}
	}

	remaining := int64(-1)
	if vk.DailyBudgetMicroUSD > 0 {
		r := vk.DailyBudgetMicroUSD - dailySpend
		if r < 0 {
			r = 0
		}
		remaining = r
	}
	if runID != "" && vk.DefaultRunBudgetMicroUSD > 0 {
		r := vk.DefaultRunBudgetMicroUSD - runSpend
		if r < 0 {
			r = 0
		}
		if remaining < 0 || r < remaining {
			remaining = r
		}
	}

	if vk.DailyBudgetMicroUSD > 0 && dailySpend >= vk.DailyBudgetMicroUSD {
		return CheckResult{
			Allowed:            false,
			Reason:             "daily_budget_exceeded",
			RunSpendMicroUSD:   runSpend,
			DailySpendMicroUSD: dailySpend,
			RemainingMicroUSD:  0,
		}
	}
	if runID != "" && vk.DefaultRunBudgetMicroUSD > 0 && runSpend >= vk.DefaultRunBudgetMicroUSD {
		return CheckResult{
			Allowed:            false,
			Reason:             "run_budget_exceeded",
			RunSpendMicroUSD:   runSpend,
			DailySpendMicroUSD: dailySpend,
			RemainingMicroUSD:  0,
		}
	}

	return CheckResult{
		Allowed:            true,
		RunSpendMicroUSD:   runSpend,
		DailySpendMicroUSD: dailySpend,
		RemainingMicroUSD:  remaining,
	}
}

func (t *Tracker) Record(keyID, runID string, costMicroUSD int64) {
	if costMicroUSD <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.nowFunc().UTC()
	day := now.Format("2006-01-02")

	b, ok := t.daily[keyID]
	if !ok || b.dayUTC != day {
		b = &dailyBucket{dayUTC: day}
		t.daily[keyID] = b
	}
	b.spendMicro += costMicroUSD

	if runID != "" {
		rk := keyID + ":" + runID
		if el, ok := t.runs[rk]; ok {
			ent := el.Value.(*runEntry)
			if now.Sub(ent.lastSeen) > t.idleTTL {
				ent.spendMicro = costMicroUSD
			} else {
				ent.spendMicro += costMicroUSD
			}
			ent.lastSeen = now
			t.lruList.MoveToFront(el)
		} else {
			ent := &runEntry{
				runKey:     rk,
				spendMicro: costMicroUSD,
				lastSeen:   now,
			}
			el := t.lruList.PushFront(ent)
			t.runs[rk] = el
			t.evictLocked()
		}
	}
}

func (t *Tracker) evictLocked() {
	for t.lruList.Len() > t.maxRuns {
		back := t.lruList.Back()
		if back == nil {
			break
		}
		ent := back.Value.(*runEntry)
		t.lruList.Remove(back)
		delete(t.runs, ent.runKey)
	}
}
