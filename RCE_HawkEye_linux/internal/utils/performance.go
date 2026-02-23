package utils

import (
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

type PerformanceMonitor struct {
	mu sync.RWMutex

	startTime         time.Time
	requestCount      int64
	successCount      int64
	errorCount        int64
	totalBytesSent    int64
	totalBytesRecv    int64
	totalResponseTime int64

	memorySamples []MemorySample
	maxSamples    int

	gcStats runtime.MemStats
}

type MemorySample struct {
	Timestamp time.Time
	Alloc     uint64
	TotalAlloc uint64
	Sys       uint64
	NumGC     uint32
}

type PerformanceStats struct {
	Uptime            string  `json:"uptime"`
	RequestsPerSecond float64 `json:"requests_per_second"`
	SuccessRate       float64 `json:"success_rate"`
	AvgResponseTime   float64 `json:"avg_response_time_ms"`
	TotalRequests     int64   `json:"total_requests"`
	SuccessCount      int64   `json:"success_count"`
	ErrorCount        int64   `json:"error_count"`
	TotalBytesSent    int64   `json:"total_bytes_sent"`
	TotalBytesRecv    int64   `json:"total_bytes_recv"`
	MemoryAllocMB     float64 `json:"memory_alloc_mb"`
	MemorySysMB       float64 `json:"memory_sys_mb"`
	GoroutineCount    int     `json:"goroutine_count"`
	GCCount           uint32  `json:"gc_count"`
}

func NewPerformanceMonitor(maxSamples int) *PerformanceMonitor {
	if maxSamples <= 0 {
		maxSamples = 100
	}
	return &PerformanceMonitor{
		startTime:     time.Now(),
		memorySamples: make([]MemorySample, 0, maxSamples),
		maxSamples:    maxSamples,
	}
}

func (pm *PerformanceMonitor) RecordRequest(success bool, responseTime time.Duration, bytesSent, bytesRecv int64) {
	atomic.AddInt64(&pm.requestCount, 1)
	if success {
		atomic.AddInt64(&pm.successCount, 1)
	} else {
		atomic.AddInt64(&pm.errorCount, 1)
	}
	atomic.AddInt64(&pm.totalBytesSent, bytesSent)
	atomic.AddInt64(&pm.totalBytesRecv, bytesRecv)
	atomic.AddInt64(&pm.totalResponseTime, int64(responseTime))
}

func (pm *PerformanceMonitor) RecordMemory() {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	runtime.ReadMemStats(&pm.gcStats)

	sample := MemorySample{
		Timestamp:  time.Now(),
		Alloc:      pm.gcStats.Alloc,
		TotalAlloc: pm.gcStats.TotalAlloc,
		Sys:        pm.gcStats.Sys,
		NumGC:      pm.gcStats.NumGC,
	}

	pm.memorySamples = append(pm.memorySamples, sample)
	if len(pm.memorySamples) > pm.maxSamples {
		pm.memorySamples = pm.memorySamples[1:]
	}
}

func (pm *PerformanceMonitor) GetStats() PerformanceStats {
	pm.mu.RLock()
	defer pm.mu.RUnlock()

	uptime := time.Since(pm.startTime)
	requestCount := atomic.LoadInt64(&pm.requestCount)
	successCount := atomic.LoadInt64(&pm.successCount)
	errorCount := atomic.LoadInt64(&pm.errorCount)
	totalResponseTime := atomic.LoadInt64(&pm.totalResponseTime)

	var rps float64
	if uptime.Seconds() > 0 {
		rps = float64(requestCount) / uptime.Seconds()
	}

	var successRate float64
	if requestCount > 0 {
		successRate = float64(successCount) / float64(requestCount) * 100
	}

	var avgResponseTime float64
	if requestCount > 0 {
		avgResponseTime = float64(totalResponseTime/int64(time.Millisecond)) / float64(requestCount)
	}

	runtime.ReadMemStats(&pm.gcStats)

	return PerformanceStats{
		Uptime:            uptime.Round(time.Second).String(),
		RequestsPerSecond: rps,
		SuccessRate:       successRate,
		AvgResponseTime:   avgResponseTime,
		TotalRequests:     requestCount,
		SuccessCount:      successCount,
		ErrorCount:        errorCount,
		TotalBytesSent:    atomic.LoadInt64(&pm.totalBytesSent),
		TotalBytesRecv:    atomic.LoadInt64(&pm.totalBytesRecv),
		MemoryAllocMB:     float64(pm.gcStats.Alloc) / 1024 / 1024,
		MemorySysMB:       float64(pm.gcStats.Sys) / 1024 / 1024,
		GoroutineCount:    runtime.NumGoroutine(),
		GCCount:           pm.gcStats.NumGC,
	}
}

func (pm *PerformanceMonitor) GetMemoryTrend() []MemorySample {
	pm.mu.RLock()
	defer pm.mu.RUnlock()

	result := make([]MemorySample, len(pm.memorySamples))
	copy(result, pm.memorySamples)
	return result
}

func (pm *PerformanceMonitor) Reset() {
	pm.mu.Lock()
	defer pm.mu.Unlock()

	pm.startTime = time.Now()
	atomic.StoreInt64(&pm.requestCount, 0)
	atomic.StoreInt64(&pm.successCount, 0)
	atomic.StoreInt64(&pm.errorCount, 0)
	atomic.StoreInt64(&pm.totalBytesSent, 0)
	atomic.StoreInt64(&pm.totalBytesRecv, 0)
	atomic.StoreInt64(&pm.totalResponseTime, 0)
	pm.memorySamples = make([]MemorySample, 0, pm.maxSamples)
}

func (pm *PerformanceMonitor) StartMonitoring(interval time.Duration) chan struct{} {
	stopChan := make(chan struct{})

	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				pm.RecordMemory()
			case <-stopChan:
				return
			}
		}
	}()

	return stopChan
}

func (s PerformanceStats) String() string {
	return fmt.Sprintf(
		"Performance Stats:\n"+
			"  Uptime: %s\n"+
			"  Requests/sec: %.2f\n"+
			"  Success Rate: %.2f%%\n"+
			"  Avg Response Time: %.2fms\n"+
			"  Total Requests: %d\n"+
			"  Memory (Alloc): %.2f MB\n"+
			"  Memory (Sys): %.2f MB\n"+
			"  Goroutines: %d\n"+
			"  GC Cycles: %d",
		s.Uptime,
		s.RequestsPerSecond,
		s.SuccessRate,
		s.AvgResponseTime,
		s.TotalRequests,
		s.MemoryAllocMB,
		s.MemorySysMB,
		s.GoroutineCount,
		s.GCCount,
	)
}

type RateLimiter struct {
	mu           sync.Mutex
	tokens       int
	maxTokens    int
	refillRate   time.Duration
	lastRefill   time.Time
}

func NewRateLimiter(maxTokens int, refillRate time.Duration) *RateLimiter {
	return &RateLimiter{
		tokens:     maxTokens,
		maxTokens:  maxTokens,
		refillRate: refillRate,
		lastRefill: time.Now(),
	}
}

func (rl *RateLimiter) Allow() bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	elapsed := now.Sub(rl.lastRefill)
	tokensToAdd := int(elapsed / rl.refillRate)

	if tokensToAdd > 0 {
		rl.tokens += tokensToAdd
		if rl.tokens > rl.maxTokens {
			rl.tokens = rl.maxTokens
		}
		rl.lastRefill = now
	}

	if rl.tokens > 0 {
		rl.tokens--
		return true
	}

	return false
}

func (rl *RateLimiter) Wait() {
	for !rl.Allow() {
		time.Sleep(rl.refillRate)
	}
}

type CircuitBreaker struct {
	mu            sync.Mutex
	failures      int
	successes     int
	failureThreshold int
	successThreshold int
	timeout       time.Duration
	state         string
	lastFailure   time.Time
}

func NewCircuitBreaker(failureThreshold, successThreshold int, timeout time.Duration) *CircuitBreaker {
	return &CircuitBreaker{
		failureThreshold: failureThreshold,
		successThreshold: successThreshold,
		timeout:          timeout,
		state:            "closed",
	}
}

func (cb *CircuitBreaker) Allow() bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	switch cb.state {
	case "closed":
		return true
	case "open":
		if time.Since(cb.lastFailure) > cb.timeout {
			cb.state = "half-open"
			return true
		}
		return false
	case "half-open":
		return true
	default:
		return false
	}
}

func (cb *CircuitBreaker) RecordSuccess() {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	cb.successes++
	cb.failures = 0

	if cb.state == "half-open" && cb.successes >= cb.successThreshold {
		cb.state = "closed"
		cb.successes = 0
	}
}

func (cb *CircuitBreaker) RecordFailure() {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	cb.failures++
	cb.successes = 0
	cb.lastFailure = time.Now()

	if cb.failures >= cb.failureThreshold {
		cb.state = "open"
	}
}

func (cb *CircuitBreaker) GetState() string {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	return cb.state
}
