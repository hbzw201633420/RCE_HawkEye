package detector

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

type VulnerabilityVerifier struct {
	client         *http.Client
	mu             sync.RWMutex
	verifiedVulns  map[string]*VerifiedVulnerability
	falsePositives map[string]bool
}

type VerifiedVulnerability struct {
	URL           string
	Payload       string
	VerifiedAt    time.Time
	Confirmations int
	Evidence      []string
	Hash          string
}

type VerificationResult struct {
	IsVerified     bool
	Confidence     float64
	Evidence       []string
	FalsePositive  bool
	Confirmations  int
}

type VerificationOption func(*VulnerabilityVerifier)

func WithVerificationTimeout(timeout time.Duration) VerificationOption {
	return func(v *VulnerabilityVerifier) {
		v.client.Timeout = timeout
	}
}

func NewVulnerabilityVerifier(opts ...VerificationOption) *VulnerabilityVerifier {
	v := &VulnerabilityVerifier{
		client: &http.Client{
			Timeout: 10 * time.Second,
		},
		verifiedVulns:  make(map[string]*VerifiedVulnerability),
		falsePositives: make(map[string]bool),
	}

	for _, opt := range opts {
		opt(v)
	}

	return v
}

func (v *VulnerabilityVerifier) Verify(ctx context.Context, vuln *VulnerabilityCandidate) (*VerificationResult, error) {
	vulnHash := v.hashVulnerability(vuln)

	v.mu.RLock()
	if v.falsePositives[vulnHash] {
		v.mu.RUnlock()
		return &VerificationResult{
			IsVerified:    false,
			FalsePositive: true,
		}, nil
	}

	if verified, ok := v.verifiedVulns[vulnHash]; ok {
		v.mu.RUnlock()
		return &VerificationResult{
			IsVerified:    true,
			Confidence:    0.95,
			Confirmations: verified.Confirmations,
			Evidence:      verified.Evidence,
		}, nil
	}
	v.mu.RUnlock()

	result := &VerificationResult{
		Confidence: 0,
		Evidence:   make([]string, 0),
	}

	confirmations := 0

	for i := 0; i < 3; i++ {
		confirmed, evidence := v.attemptConfirmation(ctx, vuln, i)
		if confirmed {
			confirmations++
			result.Evidence = append(result.Evidence, evidence...)
		}

		select {
		case <-ctx.Done():
			return result, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}

	result.Confirmations = confirmations

	switch confirmations {
	case 3:
		result.IsVerified = true
		result.Confidence = 0.95
	case 2:
		result.IsVerified = true
		result.Confidence = 0.85
	case 1:
		result.IsVerified = true
		result.Confidence = 0.70
	default:
		result.IsVerified = false
		result.FalsePositive = v.detectFalsePositive(vuln, result.Evidence)
		if result.FalsePositive {
			v.mu.Lock()
			v.falsePositives[vulnHash] = true
			v.mu.Unlock()
		}
	}

	if result.IsVerified {
		v.mu.Lock()
		v.verifiedVulns[vulnHash] = &VerifiedVulnerability{
			URL:           vuln.URL,
			Payload:       vuln.Payload,
			VerifiedAt:    time.Now(),
			Confirmations: confirmations,
			Evidence:      result.Evidence,
			Hash:          vulnHash,
		}
		v.mu.Unlock()
	}

	return result, nil
}

type VulnerabilityCandidate struct {
	URL            string
	Method         string
	Payload        string
	Parameter      string
	ExpectedOutput string
	VulnType       string
	Response       string
	StatusCode     int
}

func (v *VulnerabilityVerifier) attemptConfirmation(ctx context.Context, vuln *VulnerabilityCandidate, attempt int) (bool, []string) {
	evidence := make([]string, 0)

	confirmPayloads := v.getConfirmationPayloads(vuln, attempt)

	for _, confirmPayload := range confirmPayloads {
		req, err := http.NewRequestWithContext(ctx, vuln.Method, vuln.URL, strings.NewReader(confirmPayload))
		if err != nil {
			continue
		}

		if vuln.Method == "POST" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}

		resp, err := v.client.Do(req)
		if err != nil {
			continue
		}
		defer resp.Body.Close()

		body := make([]byte, 10000)
		n, _ := resp.Body.Read(body)
		bodyStr := string(body[:n])

		if v.checkConfirmation(bodyStr, confirmPayload, vuln.ExpectedOutput) {
			evidence = append(evidence, fmt.Sprintf("Confirmed with payload: %s", confirmPayload))
			return true, evidence
		}
	}

	return false, evidence
}

func (v *VulnerabilityVerifier) getConfirmationPayloads(vuln *VulnerabilityCandidate, attempt int) []string {
	var payloads []string

	switch attempt {
	case 0:
		payloads = v.getEchoConfirmationPayloads(vuln)
	case 1:
		payloads = v.getTimeBasedConfirmationPayloads(vuln)
	case 2:
		payloads = v.getAlternativeConfirmationPayloads(vuln)
	}

	return payloads
}

func (v *VulnerabilityVerifier) getEchoConfirmationPayloads(vuln *VulnerabilityCandidate) []string {
	marker := fmt.Sprintf("HAWKEYE_CONFIRM_%d", time.Now().Unix())

	switch vuln.VulnType {
	case "rce", "command_injection":
		return []string{
			fmt.Sprintf("; echo %s;", marker),
			fmt.Sprintf("| echo %s", marker),
			fmt.Sprintf("&& echo %s", marker),
			fmt.Sprintf("`echo %s`", marker),
			fmt.Sprintf("$(echo %s)", marker),
		}
	case "code_injection", "php":
		return []string{
			fmt.Sprintf("echo '%s';", marker),
			fmt.Sprintf("print('%s');", marker),
			fmt.Sprintf("die('%s');", marker),
			fmt.Sprintf("exit('%s');", marker),
		}
	case "template_injection":
		return []string{
			fmt.Sprintf("{{'%s'}}", marker),
			fmt.Sprintf("${'%s'}", marker),
			fmt.Sprintf("#{'%s'}", marker),
		}
	default:
		return []string{vuln.Payload}
	}
}

func (v *VulnerabilityVerifier) getTimeBasedConfirmationPayloads(vuln *VulnerabilityCandidate) []string {
	switch vuln.VulnType {
	case "rce", "command_injection":
		return []string{
			"; sleep 3;",
			"| sleep 3",
			"&& sleep 3",
			"`sleep 3`",
		}
	case "code_injection", "php":
		return []string{
			"sleep(3);",
			"usleep(3000000);",
		}
	case "template_injection":
		return []string{
			"<% sleep(3) %>",
			"{% sleep 3 %}",
		}
	default:
		return []string{}
	}
}

func (v *VulnerabilityVerifier) getAlternativeConfirmationPayloads(vuln *VulnerabilityCandidate) []string {
	switch vuln.VulnType {
	case "rce", "command_injection":
		return []string{
			"; id;",
			"; whoami;",
			"; uname -a;",
			"& whoami",
			"| id",
		}
	case "code_injection", "php":
		return []string{
			"system('id');",
			"exec('id');",
			"shell_exec('id');",
			"passthru('id');",
		}
	default:
		return []string{}
	}
}

func (v *VulnerabilityVerifier) checkConfirmation(response, payload, expected string) bool {
	if expected != "" && strings.Contains(response, expected) {
		return true
	}

	highConfidencePatterns := []string{
		"uid=\\d+\\(",
		"gid=\\d+\\(",
		"groups=\\d+\\(",
		"HAWKEYE_CONFIRM_\\d+",
		"root:[^:]*:\\d+:",
		"Linux \\S+ \\d+\\.\\d+",
		"Darwin \\S+ \\d+\\.\\d+",
		"Windows \\[Version",
		"Microsoft Windows",
		"total \\d+\\s+drwx",
		"Directory of [A-Z]:",
	}

	for _, pattern := range highConfidencePatterns {
		if strings.Contains(response, pattern) || strings.Contains(response, strings.ReplaceAll(pattern, "\\", "")) {
			return true
		}
	}

	return false
}

func (v *VulnerabilityVerifier) detectFalsePositive(vuln *VulnerabilityCandidate, evidence []string) bool {
	if len(evidence) == 0 {
		responseLower := strings.ToLower(vuln.Response)

		falsePositiveIndicators := []string{
			"not found",
			"error 404",
			"page not found",
			"access denied",
			"forbidden",
			"unauthorized",
			"invalid request",
			"bad request",
			"waf",
			"firewall",
			"blocked",
			"security",
			"captcha",
			"cloudflare",
			"incapsula",
			"akamai",
		}

		for _, indicator := range falsePositiveIndicators {
			if strings.Contains(responseLower, indicator) {
				return true
			}
		}
	}

	return false
}

func (v *VulnerabilityVerifier) hashVulnerability(vuln *VulnerabilityCandidate) string {
	data := fmt.Sprintf("%s|%s|%s|%s", vuln.URL, vuln.Method, vuln.Parameter, vuln.VulnType)
	hash := md5.Sum([]byte(data))
	return hex.EncodeToString(hash[:])
}

func (v *VulnerabilityVerifier) GetVerifiedCount() int {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return len(v.verifiedVulns)
}

func (v *VulnerabilityVerifier) GetFalsePositiveCount() int {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return len(v.falsePositives)
}

func (v *VulnerabilityVerifier) GetStatistics() map[string]interface{} {
	v.mu.RLock()
	defer v.mu.RUnlock()

	return map[string]interface{}{
		"verified_count":      len(v.verifiedVulns),
		"false_positive_count": len(v.falsePositives),
	}
}
