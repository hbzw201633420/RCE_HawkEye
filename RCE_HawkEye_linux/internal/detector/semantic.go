package detector

import (
	"regexp"
	"strings"
	"sync"
)

type SemanticAnalyzer struct {
	mu sync.RWMutex

	patterns     []*semanticPattern
	compiledREs  map[string]*regexp.Regexp
	falsePositivePatterns []*regexp.Regexp
}

type semanticPattern struct {
	Name        string
	Category    string
	Pattern     string
	Weight      float64
	Required    []string
	Excluded    []string
	ContextCheck func(string) bool
}

type SemanticResult struct {
	IsVulnerable   bool
	Confidence     float64
	Category       string
	MatchedPattern string
	Evidence       []string
	Context        map[string]interface{}
}

type SemanticOption func(*SemanticAnalyzer)

func NewSemanticAnalyzer(opts ...SemanticOption) *SemanticAnalyzer {
	sa := &SemanticAnalyzer{
		compiledREs: make(map[string]*regexp.Regexp),
		falsePositivePatterns: make([]*regexp.Regexp, 0),
	}

	sa.initPatterns()
	sa.initFalsePositivePatterns()
	sa.compilePatterns()

	for _, opt := range opts {
		opt(sa)
	}

	return sa
}

func (sa *SemanticAnalyzer) initPatterns() {
	sa.patterns = []*semanticPattern{
		{
			Name:     "unix_id_output",
			Category: "command_execution",
			Pattern:  `uid=\d+\([^)]*\)\s+gid=\d+\([^)]*\)\s+groups=`,
			Weight:   0.95,
		},
		{
			Name:     "unix_ls_output",
			Category: "command_execution",
			Pattern:  `(total\s+\d+|drwx[rwx-]+\s+\d+|-[rwxs-]+\s+\d+)`,
			Weight:   0.80,
			Required: []string{"drwx", "-rw", "total"},
		},
		{
			Name:     "etc_passwd",
			Category: "file_disclosure",
			Pattern:  `root:[^:]*:\d+:\d+:`,
			Weight:   0.95,
		},
		{
			Name:     "windows_dir_output",
			Category: "command_execution",
			Pattern:  `Directory of\s+[A-Z]:\\`,
			Weight:   0.90,
		},
		{
			Name:     "windows_whoami",
			Category: "command_execution",
			Pattern:  `[A-Za-z0-9_-]+\\[A-Za-z0-9_-]+\s*$`,
			Weight:   0.85,
		},
		{
			Name:     "php_info",
			Category: "information_disclosure",
			Pattern:  `PHP\s+(Version|Configuration)`,
			Weight:   0.90,
			Required: []string{"PHP", "Configuration"},
		},
		{
			Name:     "php_var_dump",
			Category: "code_execution",
			Pattern:  `(array\(\d+\)|string\(\d+\)|int\(\d+\)|bool\()`,
			Weight:   0.75,
			Required: []string{"array(", "string("},
		},
		{
			Name:     "python_output",
			Category: "code_execution",
			Pattern:  `Traceback\s*\(most recent call last\)`,
			Weight:   0.70,
		},
		{
			Name:     "java_exception",
			Category: "information_disclosure",
			Pattern:  `(java\.lang\.|javax\.|org\.).*Exception`,
			Weight:   0.65,
		},
		{
			Name:     "netstat_output",
			Category: "command_execution",
			Pattern:  `(Proto\s+Local|Active\s+Internet|tcp\s+\d+)`,
			Weight:   0.80,
		},
		{
			Name:     "env_output",
			Category: "information_disclosure",
			Pattern:  `(PATH=|HOME=|USER=|SHELL=|PWD=)`,
			Weight:   0.75,
		},
		{
			Name:     "ifconfig_output",
			Category: "command_execution",
			Pattern:  `(eth\d+:|inet\s+\d+\.\d+\.\d+\.\d+|ether\s+[0-9a-f:]+)`,
			Weight:   0.80,
		},
		{
			Name:     "uname_output",
			Category: "command_execution",
			Pattern:  `(Linux\s+\S+\s+\d+\.\d+|Darwin\s+\S+\s+\d+\.\d+|Windows\s+\S+\s+\[Version)`,
			Weight:   0.85,
		},
		{
			Name:     "private_key",
			Category: "sensitive_data",
			Pattern:  `BEGIN\s+(RSA\s+)?PRIVATE\s+KEY`,
			Weight:   0.99,
		},
		{
			Name:     "ssh_public_key",
			Category: "information_disclosure",
			Pattern:  `ssh-rsa\s+AAAA[0-9A-Za-z+/]+`,
			Weight:   0.85,
		},
		{
			Name:     "ctf_flag",
			Category: "sensitive_data",
			Pattern:  `(flag|FLAG|ctf|CTF|hctf|actf|qwb)\{[^}]+\}`,
			Weight:   0.99,
		},
		{
			Name:     "database_error",
			Category: "information_disclosure",
			Pattern:  `(SQL\s+syntax|mysql_|ORA-\d+|PostgreSQL.*ERROR)`,
			Weight:   0.70,
		},
		{
			Name:     "template_error",
			Category: "template_injection",
			Pattern:  `(TemplateSyntaxError|TemplateRuntimeError|Twig_Error)`,
			Weight:   0.85,
		},
		{
			Name:     "deserialization_error",
			Category: "deserialization",
			Pattern:  `(unserialize\(\)|ObjectInputStream|pickle\.loads|yaml\.load)`,
			Weight:   0.80,
		},
		{
			Name:     "expression_result",
			Category: "template_injection",
			Pattern:  `^49$`,
			Weight:   0.90,
			ContextCheck: func(s string) bool {
				return strings.TrimSpace(s) == "49"
			},
		},
		{
			Name:     "hawkeye_marker",
			Category: "command_execution",
			Pattern:  `HAWKEYE_TEST_\d+|RCE_TEST_MARKER_\d+`,
			Weight:   0.99,
		},
	}
}

func (sa *SemanticAnalyzer) initFalsePositivePatterns() {
	sa.falsePositivePatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)<title>.*not found.*</title>`),
		regexp.MustCompile(`(?i)<title>.*error\s*404.*</title>`),
		regexp.MustCompile(`(?i)<title>.*access denied.*</title>`),
		regexp.MustCompile(`(?i)<title>.*forbidden.*</title>`),
		regexp.MustCompile(`(?i)cloudflare.*ray\s*id`),
		regexp.MustCompile(`(?i)incapsula.*incident`),
		regexp.MustCompile(`(?i)request blocked`),
		regexp.MustCompile(`(?i)security.*blocked`),
		regexp.MustCompile(`(?i)waf.*blocked`),
		regexp.MustCompile(`(?i)captcha.*required`),
	}
}

func (sa *SemanticAnalyzer) compilePatterns() {
	for _, p := range sa.patterns {
		re, err := regexp.Compile(p.Pattern)
		if err == nil {
			sa.compiledREs[p.Name] = re
		}
	}
}

func (sa *SemanticAnalyzer) Analyze(response, baseline string) *SemanticResult {
	sa.mu.RLock()
	defer sa.mu.RUnlock()

	result := &SemanticResult{
		Evidence: make([]string, 0),
		Context:  make(map[string]interface{}),
	}

	for _, fp := range sa.falsePositivePatterns {
		if fp.MatchString(response) {
			result.IsVulnerable = false
			result.Context["false_positive_reason"] = "matched_error_page"
			return result
		}
	}

	if baseline != "" && response == baseline {
		result.IsVulnerable = false
		result.Context["reason"] = "identical_to_baseline"
		return result
	}

	var totalWeight float64
	var matchedPatterns []string
	var categories = make(map[string]float64)

	for _, p := range sa.patterns {
		re, ok := sa.compiledREs[p.Name]
		if !ok {
			continue
		}

		if p.ContextCheck != nil {
			if !p.ContextCheck(response) {
				continue
			}
		}

		if re.MatchString(response) {
			if p.Required != nil {
				allRequired := true
				for _, req := range p.Required {
					if !strings.Contains(response, req) {
						allRequired = false
						break
					}
				}
				if !allRequired {
					continue
				}
			}

			if p.Excluded != nil {
				hasExcluded := false
				for _, exc := range p.Excluded {
					if strings.Contains(response, exc) {
						hasExcluded = true
						break
					}
				}
				if hasExcluded {
					continue
				}
			}

			totalWeight += p.Weight
			matchedPatterns = append(matchedPatterns, p.Name)
			categories[p.Category] += p.Weight
			result.Evidence = append(result.Evidence, "Matched pattern: "+p.Name)
		}
	}

	if len(matchedPatterns) > 0 {
		result.IsVulnerable = true
		result.MatchedPattern = strings.Join(matchedPatterns, ", ")

		maxWeight := 0.0
		for cat, weight := range categories {
			if weight > maxWeight {
				maxWeight = weight
				result.Category = cat
			}
		}

		if totalWeight > 1.0 {
			totalWeight = 1.0
		}
		result.Confidence = totalWeight

		if baseline != "" {
			for _, mp := range matchedPatterns {
				if re, ok := sa.compiledREs[mp]; ok {
					if re.MatchString(baseline) {
						result.Confidence *= 0.5
						result.Evidence = append(result.Evidence, "Pattern also in baseline, confidence reduced")
						break
					}
				}
			}
		}
	}

	result.Context["matched_count"] = len(matchedPatterns)
	result.Context["patterns"] = matchedPatterns

	return result
}

func (sa *SemanticAnalyzer) AnalyzeWithContext(response, baseline string, context map[string]interface{}) *SemanticResult {
	result := sa.Analyze(response, baseline)

	for k, v := range context {
		result.Context[k] = v
	}

	if expectedOutput, ok := context["expected_output"].(string); ok && expectedOutput != "" {
		if strings.Contains(response, expectedOutput) {
			result.IsVulnerable = true
			result.Confidence = 0.95
			result.Evidence = append(result.Evidence, "Found expected output: "+expectedOutput)
		}
	}

	if responseTime, ok := context["response_time"].(float64); ok {
		if expectedDelay, ok := context["expected_delay"].(float64); ok {
			if responseTime >= expectedDelay*0.8 {
				result.Evidence = append(result.Evidence, "Time-based confirmation")
				result.Confidence += 0.2
				if result.Confidence > 1.0 {
					result.Confidence = 1.0
				}
			}
		}
	}

	return result
}

func (sa *SemanticAnalyzer) GetCategories() []string {
	categories := make(map[string]bool)
	for _, p := range sa.patterns {
		categories[p.Category] = true
	}

	var result []string
	for cat := range categories {
		result = append(result, cat)
	}
	return result
}

func (sa *SemanticAnalyzer) GetPatternCount() int {
	return len(sa.patterns)
}
