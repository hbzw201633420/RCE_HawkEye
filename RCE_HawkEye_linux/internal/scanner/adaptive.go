package scanner

import (
	"sync"
	"sync/atomic"
	"time"
)

type AdaptiveStrategy struct {
	mu sync.RWMutex

	successRate      float64
	avgResponseTime  time.Duration
	errorRate        float64
	blockedRate      float64

	optimalConcurrency int
	currentConcurrency int32

	payloadSuccessCount map[string]int64
	payloadTotalCount   map[string]int64
	payloadScores       map[string]float64

	responseTimes []time.Duration
	timeWindow    time.Duration

	wafDetected    bool
	wafType        string
	stealthMode    bool

	lastAdjustment time.Time
	adjustInterval time.Duration
}

type AdaptiveOption func(*AdaptiveStrategy)

func WithInitialConcurrency(n int) AdaptiveOption {
	return func(a *AdaptiveStrategy) {
		a.optimalConcurrency = n
		a.currentConcurrency = int32(n)
	}
}

func WithTimeWindow(d time.Duration) AdaptiveOption {
	return func(a *AdaptiveStrategy) {
		a.timeWindow = d
	}
}

func NewAdaptiveStrategy(opts ...AdaptiveOption) *AdaptiveStrategy {
	a := &AdaptiveStrategy{
		optimalConcurrency:   10,
		currentConcurrency:   10,
		payloadSuccessCount:  make(map[string]int64),
		payloadTotalCount:    make(map[string]int64),
		payloadScores:        make(map[string]float64),
		responseTimes:        make([]time.Duration, 0, 100),
		timeWindow:           30 * time.Second,
		adjustInterval:       5 * time.Second,
		lastAdjustment:       time.Now(),
	}

	for _, opt := range opts {
		opt(a)
	}

	return a
}

func (a *AdaptiveStrategy) RecordResult(payloadType string, success bool, responseTime time.Duration, blocked bool) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if success {
		a.payloadSuccessCount[payloadType]++
	}
	a.payloadTotalCount[payloadType]++

	a.responseTimes = append(a.responseTimes, responseTime)
	if len(a.responseTimes) > 100 {
		a.responseTimes = a.responseTimes[1:]
	}

	if blocked {
		a.blockedRate = a.blockedRate*0.9 + 0.1
	} else {
		a.blockedRate = a.blockedRate * 0.9
	}

	a.updateScores()
}

func (a *AdaptiveStrategy) updateScores() {
	for pType, total := range a.payloadTotalCount {
		if total > 0 {
			success := a.payloadSuccessCount[pType]
			a.payloadScores[pType] = float64(success) / float64(total)
		}
	}

	totalReqs := int64(0)
	totalSuccess := int64(0)
	for _, total := range a.payloadTotalCount {
		totalReqs += total
	}
	for _, success := range a.payloadSuccessCount {
		totalSuccess += success
	}

	if totalReqs > 0 {
		a.successRate = float64(totalSuccess) / float64(totalReqs)
	}

	if len(a.responseTimes) > 0 {
		var sum time.Duration
		for _, t := range a.responseTimes {
			sum += t
		}
		a.avgResponseTime = sum / time.Duration(len(a.responseTimes))
	}
}

func (a *AdaptiveStrategy) GetOptimalConcurrency() int {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if time.Since(a.lastAdjustment) < a.adjustInterval {
		return int(a.currentConcurrency)
	}

	a.lastAdjustment = time.Now()

	if a.blockedRate > 0.3 {
		newConc := int(a.currentConcurrency) - 2
		if newConc < 1 {
			newConc = 1
		}
		atomic.StoreInt32(&a.currentConcurrency, int32(newConc))
		a.stealthMode = true
		return newConc
	}

	if a.avgResponseTime > 2*time.Second {
		newConc := int(a.currentConcurrency) - 1
		if newConc < 1 {
			newConc = 1
		}
		atomic.StoreInt32(&a.currentConcurrency, int32(newConc))
		return newConc
	}

	if a.avgResponseTime < 200*time.Millisecond && a.blockedRate < 0.1 {
		newConc := int(a.currentConcurrency) + 2
		if newConc > a.optimalConcurrency*2 {
			newConc = a.optimalConcurrency * 2
		}
		atomic.StoreInt32(&a.currentConcurrency, int32(newConc))
		return newConc
	}

	return int(a.currentConcurrency)
}

func (a *AdaptiveStrategy) ShouldUseStealthMode() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.stealthMode || a.blockedRate > 0.2
}

func (a *AdaptiveStrategy) GetDelay() time.Duration {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if a.stealthMode || a.blockedRate > 0.3 {
		return time.Duration(500+a.blockedRate*1000) * time.Millisecond
	}

	if a.blockedRate > 0.1 {
		return time.Duration(200 + a.blockedRate*300) * time.Millisecond
	}

	return 0
}

func (a *AdaptiveStrategy) GetPayloadPriority(payloadType string) float64 {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if score, ok := a.payloadScores[payloadType]; ok {
		return score
	}
	return 0.5
}

func (a *AdaptiveStrategy) SortPayloadsByPriority(payloads []string) []string {
	a.mu.RLock()
	defer a.mu.RUnlock()

	type scoredPayload struct {
		payload string
		score   float64
	}

	var scored []scoredPayload
	for _, p := range payloads {
		score := a.payloadScores[p]
		scored = append(scored, scoredPayload{payload: p, score: score})
	}

	for i := 0; i < len(scored)-1; i++ {
		for j := i + 1; j < len(scored); j++ {
			if scored[j].score > scored[i].score {
				scored[i], scored[j] = scored[j], scored[i]
			}
		}
	}

	result := make([]string, len(scored))
	for i, s := range scored {
		result[i] = s.payload
	}

	return result
}

func (a *AdaptiveStrategy) SetWAFDetected(wafType string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.wafDetected = true
	a.wafType = wafType
	a.stealthMode = true
}

func (a *AdaptiveStrategy) GetWAFType() string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.wafType
}

func (a *AdaptiveStrategy) GetStatistics() map[string]interface{} {
	a.mu.RLock()
	defer a.mu.RUnlock()

	return map[string]interface{}{
		"success_rate":        a.successRate,
		"avg_response_time":   a.avgResponseTime.String(),
		"blocked_rate":        a.blockedRate,
		"current_concurrency": a.currentConcurrency,
		"stealth_mode":        a.stealthMode,
		"waf_detected":        a.wafDetected,
		"waf_type":            a.wafType,
		"payload_scores":      a.payloadScores,
	}
}

func (a *AdaptiveStrategy) Reset() {
	a.mu.Lock()
	defer a.mu.Unlock()

	a.successRate = 0
	a.avgResponseTime = 0
	a.blockedRate = 0
	a.stealthMode = false
	a.wafDetected = false
	a.wafType = ""
	a.payloadSuccessCount = make(map[string]int64)
	a.payloadTotalCount = make(map[string]int64)
	a.payloadScores = make(map[string]float64)
	a.responseTimes = make([]time.Duration, 0, 100)
	a.currentConcurrency = int32(a.optimalConcurrency)
	a.lastAdjustment = time.Now()
}
