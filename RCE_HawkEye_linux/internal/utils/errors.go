package utils

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"time"
)

type ErrorCode string

const (
	ErrCodeNetwork       ErrorCode = "NETWORK_ERROR"
	ErrCodeTimeout       ErrorCode = "TIMEOUT_ERROR"
	ErrCodeRateLimit     ErrorCode = "RATE_LIMIT_ERROR"
	ErrCodeWAFBlocked    ErrorCode = "WAF_BLOCKED"
	ErrCodeInvalidInput  ErrorCode = "INVALID_INPUT"
	ErrCodeInternal      ErrorCode = "INTERNAL_ERROR"
	ErrCodeConfig        ErrorCode = "CONFIG_ERROR"
	ErrCodeScan          ErrorCode = "SCAN_ERROR"
	ErrCodePayload       ErrorCode = "PAYLOAD_ERROR"
	ErrCodeDetection     ErrorCode = "DETECTION_ERROR"
)

type HawkEyeError struct {
	Code       ErrorCode
	Message    string
	Cause      error
	Context    map[string]interface{}
	Stack      string
	Timestamp  time.Time
	Retryable  bool
}

func (e *HawkEyeError) Error() string {
	var cause string
	if e.Cause != nil {
		cause = fmt.Sprintf(" | cause: %v", e.Cause)
	}
	return fmt.Sprintf("[%s] %s%s", e.Code, e.Message, cause)
}

func (e *HawkEyeError) Unwrap() error {
	return e.Cause
}

func NewError(code ErrorCode, message string, opts ...ErrorOption) *HawkEyeError {
	err := &HawkEyeError{
		Code:      code,
		Message:   message,
		Context:   make(map[string]interface{}),
		Timestamp: time.Now(),
		Stack:     getStackTrace(),
	}

	for _, opt := range opts {
		opt(err)
	}

	return err
}

type ErrorOption func(*HawkEyeError)

func WithCause(cause error) ErrorOption {
	return func(e *HawkEyeError) {
		e.Cause = cause
	}
}

func WithContext(key string, value interface{}) ErrorOption {
	return func(e *HawkEyeError) {
		e.Context[key] = value
	}
}

func WithRetryable(retryable bool) ErrorOption {
	return func(e *HawkEyeError) {
		e.Retryable = retryable
	}
}

func getStackTrace() string {
	const depth = 32
	var pcs [depth]uintptr
	n := runtime.Callers(3, pcs[:])

	var sb strings.Builder
	frames := runtime.CallersFrames(pcs[:n])
	for {
		frame, more := frames.Next()
		if !strings.Contains(frame.File, "runtime/") {
			sb.WriteString(fmt.Sprintf("%s:%d %s\n", frame.File, frame.Line, frame.Function))
		}
		if !more {
			break
		}
	}
	return sb.String()
}

func IsRetryable(err error) bool {
	var he *HawkEyeError
	if errors.As(err, &he) {
		return he.Retryable
	}

	if errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, context.Canceled) {
		return true
	}

	return false
}

func GetErrorCode(err error) ErrorCode {
	var he *HawkEyeError
	if errors.As(err, &he) {
		return he.Code
	}
	return ErrCodeInternal
}

type ErrorHandler struct {
	mu           sync.RWMutex
	errorCounts  map[ErrorCode]int64
	lastErrors   []*HawkEyeError
	maxLastErrors int
	onError      func(*HawkEyeError)
}

func NewErrorHandler(maxLastErrors int) *ErrorHandler {
	if maxLastErrors <= 0 {
		maxLastErrors = 100
	}
	return &ErrorHandler{
		errorCounts:   make(map[ErrorCode]int64),
		lastErrors:    make([]*HawkEyeError, 0, maxLastErrors),
		maxLastErrors: maxLastErrors,
	}
}

func (eh *ErrorHandler) Handle(err error) {
	if err == nil {
		return
	}

	var he *HawkEyeError
	if !errors.As(err, &he) {
		he = NewError(ErrCodeInternal, err.Error(), WithCause(err))
	}

	eh.mu.Lock()
	defer eh.mu.Unlock()

	eh.errorCounts[he.Code]++

	eh.lastErrors = append(eh.lastErrors, he)
	if len(eh.lastErrors) > eh.maxLastErrors {
		eh.lastErrors = eh.lastErrors[1:]
	}

	if eh.onError != nil {
		go eh.onError(he)
	}
}

func (eh *ErrorHandler) SetErrorHandler(handler func(*HawkEyeError)) {
	eh.mu.Lock()
	defer eh.mu.Unlock()
	eh.onError = handler
}

func (eh *ErrorHandler) GetErrorCounts() map[ErrorCode]int64 {
	eh.mu.RLock()
	defer eh.mu.RUnlock()

	result := make(map[ErrorCode]int64)
	for k, v := range eh.errorCounts {
		result[k] = v
	}
	return result
}

func (eh *ErrorHandler) GetLastErrors(count int) []*HawkEyeError {
	eh.mu.RLock()
	defer eh.mu.RUnlock()

	if count > len(eh.lastErrors) {
		count = len(eh.lastErrors)
	}

	result := make([]*HawkEyeError, count)
	copy(result, eh.lastErrors[len(eh.lastErrors)-count:])
	return result
}

func (eh *ErrorHandler) Reset() {
	eh.mu.Lock()
	defer eh.mu.Unlock()

	eh.errorCounts = make(map[ErrorCode]int64)
	eh.lastErrors = make([]*HawkEyeError, 0, eh.maxLastErrors)
}

type RetryConfig struct {
	MaxAttempts  int
	InitialDelay time.Duration
	MaxDelay     time.Duration
	Multiplier   float64
	Retryable    func(error) bool
}

func DefaultRetryConfig() *RetryConfig {
	return &RetryConfig{
		MaxAttempts:  3,
		InitialDelay: 100 * time.Millisecond,
		MaxDelay:     5 * time.Second,
		Multiplier:   2.0,
		Retryable:    IsRetryable,
	}
}

func Retry(ctx context.Context, config *RetryConfig, fn func() error) error {
	var lastErr error
	delay := config.InitialDelay

	for attempt := 1; attempt <= config.MaxAttempts; attempt++ {
		err := fn()
		if err == nil {
			return nil
		}

		lastErr = err

		if !config.Retryable(err) {
			return err
		}

		if attempt == config.MaxAttempts {
			break
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}

		delay = time.Duration(float64(delay) * config.Multiplier)
		if delay > config.MaxDelay {
			delay = config.MaxDelay
		}
	}

	return NewError(ErrCodeInternal, "max retry attempts exceeded",
		WithCause(lastErr),
		WithContext("attempts", config.MaxAttempts),
	)
}

type RecoveryFunc func(interface{})

func Recover(fn func(), onPanic RecoveryFunc) {
	defer func() {
		if r := recover(); r != nil {
			if onPanic != nil {
				onPanic(r)
			}
		}
	}()
	fn()
}

func RecoverWithLog(fn func(), logger func(string, ...interface{})) {
	Recover(fn, func(r interface{}) {
		if logger != nil {
			logger("Panic recovered: %v", r)
		}
	})
}

func WrapWithRecovery(fn func() error, onPanic func(interface{}) error) error {
	defer func() {
		if r := recover(); r != nil {
			if onPanic != nil {
				_ = onPanic(r)
			}
		}
	}()
	return fn()
}
