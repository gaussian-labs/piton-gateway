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
	runID      string
	spendMicro int64
	lastSeen   time.Time
}

type keyRunLRU struct {
	lruList *list.List
	runs    map[string]*list.Element
}

type dailyBucket struct {
	dayUTC     string
	spendMicro int64
}

type Tracker struct {
	mu            sync.Mutex
	maxRunsPerKey int
	idleTTL       time.Duration
	keyRuns       map[string]*keyRunLRU
	daily         map[string]*dailyBucket
	nowFunc       func() time.Time
}

func NewTracker(maxRuns int, idleTTL time.Duration) *Tracker {
	if maxRuns <= 0 {
		maxRuns = 10_000
	}
	if idleTTL <= 0 {
		idleTTL = time.Hour
	}
	return &Tracker{
		maxRunsPerKey: maxRuns,
		idleTTL:       idleTTL,
		keyRuns:       make(map[string]*keyRunLRU),
		daily:         make(map[string]*dailyBucket),
		nowFunc:       time.Now,
	}
}

type CheckResult struct {
	Allowed            bool
	Reason             string
	RunSpendMicroUSD   int64
	DailySpendMicroUSD int64
	RemainingMicroUSD  int64 // min remaining across active limits (-1 if unlimited)
}

func (t *Tracker) getOrCreateKeyLRULocked(keyID string) *keyRunLRU {
	kl, ok := t.keyRuns[keyID]
	if !ok {
		kl = &keyRunLRU{
			lruList: list.New(),
			runs:    make(map[string]*list.Element),
		}
		t.keyRuns[keyID] = kl
	}
	return kl
}

func (t *Tracker) getRunSpendLocked(keyID, runID string, now time.Time) int64 {
	if runID == "" {
		return 0
	}
	kl, ok := t.keyRuns[keyID]
	if !ok {
		return 0
	}
	el, ok := kl.runs[runID]
	if !ok {
		return 0
	}
	ent := el.Value.(*runEntry)
	if now.Sub(ent.lastSeen) > t.idleTTL {
		kl.lruList.Remove(el)
		delete(kl.runs, runID)
		return 0
	}
	ent.lastSeen = now
	kl.lruList.MoveToFront(el)
	return ent.spendMicro
}

func (t *Tracker) addSpendLocked(keyID, runID string, deltaMicro int64, now time.Time) {
	if deltaMicro == 0 {
		return
	}
	day := now.Format("2006-01-02")
	b, ok := t.daily[keyID]
	if !ok || b.dayUTC != day {
		b = &dailyBucket{dayUTC: day}
		t.daily[keyID] = b
	}
	b.spendMicro += deltaMicro
	if b.spendMicro < 0 {
		b.spendMicro = 0
	}

	if runID == "" {
		return
	}
	kl := t.getOrCreateKeyLRULocked(keyID)
	if el, ok := kl.runs[runID]; ok {
		ent := el.Value.(*runEntry)
		if now.Sub(ent.lastSeen) > t.idleTTL {
			ent.spendMicro = 0
		}
		ent.spendMicro += deltaMicro
		if ent.spendMicro < 0 {
			ent.spendMicro = 0
		}
		ent.lastSeen = now
		kl.lruList.MoveToFront(el)
		return
	}
	if deltaMicro < 0 {
		deltaMicro = 0
	}
	ent := &runEntry{
		runID:      runID,
		spendMicro: deltaMicro,
		lastSeen:   now,
	}
	el := kl.lruList.PushFront(ent)
	kl.runs[runID] = el
	for kl.lruList.Len() > t.maxRunsPerKey {
		back := kl.lruList.Back()
		if back == nil {
			break
		}
		old := back.Value.(*runEntry)
		kl.lruList.Remove(back)
		delete(kl.runs, old.runID)
	}
}

func (t *Tracker) Check(vk *config.VirtualKeyConfig, runID string) CheckResult {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.checkLocked(vk, runID, t.nowFunc().UTC(), 0)
}

func (t *Tracker) checkLocked(vk *config.VirtualKeyConfig, runID string, now time.Time, estMicro int64) CheckResult {
	day := now.Format("2006-01-02")
	var dailySpend int64
	if b, ok := t.daily[vk.ID]; ok && b.dayUTC == day {
		dailySpend = b.spendMicro
	}
	runSpend := t.getRunSpendLocked(vk.ID, runID, now)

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

	if vk.DailyBudgetMicroUSD > 0 && (dailySpend >= vk.DailyBudgetMicroUSD || (estMicro > 0 && dailySpend+estMicro > vk.DailyBudgetMicroUSD)) {
		return CheckResult{
			Allowed:            false,
			Reason:             "daily_budget_exceeded",
			RunSpendMicroUSD:   runSpend,
			DailySpendMicroUSD: dailySpend,
			RemainingMicroUSD:  remaining,
		}
	}
	if runID != "" && vk.DefaultRunBudgetMicroUSD > 0 && (runSpend >= vk.DefaultRunBudgetMicroUSD || (estMicro > 0 && runSpend+estMicro > vk.DefaultRunBudgetMicroUSD)) {
		return CheckResult{
			Allowed:            false,
			Reason:             "run_budget_exceeded",
			RunSpendMicroUSD:   runSpend,
			DailySpendMicroUSD: dailySpend,
			RemainingMicroUSD:  remaining,
		}
	}

	return CheckResult{
		Allowed:            true,
		RunSpendMicroUSD:   runSpend,
		DailySpendMicroUSD: dailySpend,
		RemainingMicroUSD:  remaining,
	}
}

// Reserve atomically checks budgets including estMicroUSD and reserves estMicroUSD
// pre-flight to eliminate concurrent TOCTOU overspend. Returns a settle callback
// that adjusts the delta (actualMicroUSD - estMicroUSD) once the response completes.
func (t *Tracker) Reserve(vk *config.VirtualKeyConfig, runID string, estMicroUSD int64) (CheckResult, func(actualMicroUSD int64)) {
	if estMicroUSD < 0 {
		estMicroUSD = 0
	}
	t.mu.Lock()
	now := t.nowFunc().UTC()
	res := t.checkLocked(vk, runID, now, estMicroUSD)
	if !res.Allowed {
		t.mu.Unlock()
		return res, func(int64) {}
	}
	if estMicroUSD > 0 {
		t.addSpendLocked(vk.ID, runID, estMicroUSD, now)
	}
	t.mu.Unlock()

	var once sync.Once
	settle := func(actualMicroUSD int64) {
		once.Do(func() {
			if actualMicroUSD < 0 {
				actualMicroUSD = 0
			}
			delta := actualMicroUSD - estMicroUSD
			if delta == 0 {
				return
			}
			t.mu.Lock()
			t.addSpendLocked(vk.ID, runID, delta, t.nowFunc().UTC())
			t.mu.Unlock()
		})
	}
	return res, settle
}

func (t *Tracker) Record(keyID, runID string, costMicroUSD int64) {
	if costMicroUSD <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.addSpendLocked(keyID, runID, costMicroUSD, t.nowFunc().UTC())
}
