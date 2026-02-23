package utils

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

type SecurityValidator struct {
	mu sync.RWMutex

	blockedPatterns []*regexp.Regexp
	allowedSchemes  map[string]bool
	maxURLLength    int
	maxParamLength  int
}

type SecurityOption func(*SecurityValidator)

func WithMaxURLLength(length int) SecurityOption {
	return func(sv *SecurityValidator) {
		sv.maxURLLength = length
	}
}

func WithMaxParamLength(length int) SecurityOption {
	return func(sv *SecurityValidator) {
		sv.maxParamLength = length
	}
}

func NewSecurityValidator(opts ...SecurityOption) *SecurityValidator {
	sv := &SecurityValidator{
		allowedSchemes: map[string]bool{
			"http":  true,
			"https": true,
		},
		maxURLLength:   2048,
		maxParamLength: 10000,
		blockedPatterns: []*regexp.Regexp{
			regexp.MustCompile(`(?i)javascript\s*:`),
			regexp.MustCompile(`(?i)vbscript\s*:`),
			regexp.MustCompile(`(?i)data\s*:`),
			regexp.MustCompile(`(?i)file\s*:`),
			regexp.MustCompile(`(?i)<\s*script`),
			regexp.MustCompile(`(?i)<\s*iframe`),
			regexp.MustCompile(`(?i)<\s*object`),
			regexp.MustCompile(`(?i)<\s*embed`),
			regexp.MustCompile(`(?i)on\w+\s*=`),
		},
	}

	for _, opt := range opts {
		opt(sv)
	}

	return sv
}

type ValidationResult struct {
	IsValid    bool     `json:"is_valid"`
	Errors     []string `json:"errors"`
	Warnings   []string `json:"warnings"`
	Sanitized  string   `json:"sanitized,omitempty"`
	RiskLevel  string   `json:"risk_level"`
}

func (sv *SecurityValidator) ValidateURL(rawURL string) *ValidationResult {
	result := &ValidationResult{
		IsValid:   true,
		Errors:    make([]string, 0),
		Warnings:  make([]string, 0),
		RiskLevel: "low",
	}

	if len(rawURL) > sv.maxURLLength {
		result.IsValid = false
		result.Errors = append(result.Errors, "URL exceeds maximum length")
		result.RiskLevel = "high"
		return result
	}

	parsed, err := url.Parse(rawURL)
	if err != nil {
		result.IsValid = false
		result.Errors = append(result.Errors, "Invalid URL format")
		result.RiskLevel = "high"
		return result
	}

	if !sv.allowedSchemes[parsed.Scheme] {
		result.IsValid = false
		result.Errors = append(result.Errors, "URL scheme not allowed: "+parsed.Scheme)
		result.RiskLevel = "high"
		return result
	}

	if parsed.Host == "" {
		result.IsValid = false
		result.Errors = append(result.Errors, "URL host is empty")
		result.RiskLevel = "medium"
		return result
	}

	if strings.Contains(parsed.Host, "localhost") ||
		strings.Contains(parsed.Host, "127.0.0.1") ||
		strings.Contains(parsed.Host, "0.0.0.0") ||
		strings.HasPrefix(parsed.Host, "192.168.") ||
		strings.HasPrefix(parsed.Host, "10.") ||
		strings.HasPrefix(parsed.Host, "172.16.") {
		result.Warnings = append(result.Warnings, "URL points to internal/private network")
		result.RiskLevel = "medium"
	}

	for _, pattern := range sv.blockedPatterns {
		if pattern.MatchString(rawURL) {
			result.Warnings = append(result.Warnings, "URL contains potentially dangerous pattern")
			result.RiskLevel = "medium"
			break
		}
	}

	return result
}

func (sv *SecurityValidator) ValidateParameter(param, value string) *ValidationResult {
	result := &ValidationResult{
		IsValid:   true,
		Errors:    make([]string, 0),
		Warnings:  make([]string, 0),
		RiskLevel: "low",
	}

	if len(value) > sv.maxParamLength {
		result.IsValid = false
		result.Errors = append(result.Errors, "Parameter value exceeds maximum length")
		result.RiskLevel = "high"
		return result
	}

	for _, pattern := range sv.blockedPatterns {
		if pattern.MatchString(value) {
			result.Warnings = append(result.Warnings, "Parameter contains potentially dangerous pattern")
			result.RiskLevel = "medium"
			break
		}
	}

	return result
}

func (sv *SecurityValidator) SanitizeInput(input string) string {
	input = strings.TrimSpace(input)

	input = regexp.MustCompile(`(?i)<\s*script[^>]*>.*?<\s*/\s*script\s*>`).ReplaceAllString(input, "")
	input = regexp.MustCompile(`(?i)<\s*iframe[^>]*>.*?<\s*/\s*iframe\s*>`).ReplaceAllString(input, "")
	input = regexp.MustCompile(`(?i)<\s*object[^>]*>.*?<\s*/\s*object\s*>`).ReplaceAllString(input, "")
	input = regexp.MustCompile(`(?i)<\s*embed[^>]*>`).ReplaceAllString(input, "")

	input = regexp.MustCompile(`(?i)javascript\s*:`).ReplaceAllString(input, "")
	input = regexp.MustCompile(`(?i)vbscript\s*:`).ReplaceAllString(input, "")
	input = regexp.MustCompile(`(?i)data\s*:`).ReplaceAllString(input, "")

	input = strings.ReplaceAll(input, "<", "&lt;")
	input = strings.ReplaceAll(input, ">", "&gt;")
	input = strings.ReplaceAll(input, "\"", "&quot;")
	input = strings.ReplaceAll(input, "'", "&#x27;")
	input = strings.ReplaceAll(input, "/", "&#x2F;")

	return input
}

type RateLimitStore struct {
	mu      sync.RWMutex
	entries map[string]*rateLimitEntry
}

type rateLimitEntry struct {
	count     int
	firstSeen time.Time
	lastSeen  time.Time
}

func NewRateLimitStore() *RateLimitStore {
	return &RateLimitStore{
		entries: make(map[string]*rateLimitEntry),
	}
}

func (rls *RateLimitStore) Check(key string, maxRequests int, window time.Duration) bool {
	rls.mu.Lock()
	defer rls.mu.Unlock()

	now := time.Now()

	entry, exists := rls.entries[key]
	if !exists || now.Sub(entry.firstSeen) > window {
		rls.entries[key] = &rateLimitEntry{
			count:     1,
			firstSeen: now,
			lastSeen:  now,
		}
		return true
	}

	if entry.count >= maxRequests {
		return false
	}

	entry.count++
	entry.lastSeen = now
	return true
}

func (rls *RateLimitStore) Cleanup(maxAge time.Duration) {
	rls.mu.Lock()
	defer rls.mu.Unlock()

	now := time.Now()
	for key, entry := range rls.entries {
		if now.Sub(entry.lastSeen) > maxAge {
			delete(rls.entries, key)
		}
	}
}

func GenerateSecureToken(length int) (string, error) {
	bytes := make([]byte, length)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes), nil
}

func HashToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

type InputSanitizer struct {
	htmlEntities map[rune]string
}

func NewInputSanitizer() *InputSanitizer {
	return &InputSanitizer{
		htmlEntities: map[rune]string{
			'<':  "&lt;",
			'>':  "&gt;",
			'"':  "&quot;",
			'\'': "&#x27;",
			'&':  "&amp;",
			'/':  "&#x2F;",
			'`':  "&#x60;",
			'=':  "&#x3D;",
		},
	}
}

func (is *InputSanitizer) EscapeHTML(input string) string {
	var result strings.Builder
	result.Grow(len(input) * 2)

	for _, r := range input {
		if entity, ok := is.htmlEntities[r]; ok {
			result.WriteString(entity)
		} else {
			result.WriteRune(r)
		}
	}

	return result.String()
}

func (is *InputSanitizer) EscapeJS(input string) string {
	var result strings.Builder
	result.Grow(len(input) * 2)

	for _, r := range input {
		switch r {
		case '\\':
			result.WriteString("\\\\")
		case '"':
			result.WriteString("\\\"")
		case '\'':
			result.WriteString("\\'")
		case '\n':
			result.WriteString("\\n")
		case '\r':
			result.WriteString("\\r")
		case '\t':
			result.WriteString("\\t")
		case '<':
			result.WriteString("\\x3C")
		case '>':
			result.WriteString("\\x3E")
		case '&':
			result.WriteString("\\x26")
		default:
			if r < 32 || r > 126 {
				result.WriteString(fmt.Sprintf("\\u%04X", r))
			} else {
				result.WriteRune(r)
			}
		}
	}

	return result.String()
}

func (is *InputSanitizer) EscapeURL(input string) string {
	var result strings.Builder
	result.Grow(len(input) * 3)

	for _, r := range input {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '-' || r == '_' || r == '.' || r == '~' {
			result.WriteRune(r)
		} else {
			result.WriteString(fmt.Sprintf("%%%02X", r))
		}
	}

	return result.String()
}

