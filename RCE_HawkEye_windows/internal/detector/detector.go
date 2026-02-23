package detector

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/hbzw/RCE_HawkEye_go/internal/types"
)

var (
	compiledPatterns     []compiledPattern
	compiledPatternsOnce sync.Once
)

type compiledPattern struct {
	regex       *regexp.Regexp
	description string
	confidence  float64
}

func initPatterns() {
	patterns := []struct {
		pattern     string
		description string
		confidence  float64
	}{
		{`uid=\d+\([^)]*\)\s+gid=\d+\([^)]*\)\s+groups=`, "id命令输出", 0.95},
		{`total\s+\d+\s+drwx[rwx-]+\s+\d+`, "ls -la输出", 0.90},
		{`drwx[rwx-]+\s+\d+\s+\w+\s+\w+\s+\d+\s+\w+\s+\d+\s+[\d:]+\s+\S+`, "ls -la详细输出", 0.90},
		{`-rw[rwx-]+\s+\d+\s+\w+\s+\w+\s+\d+\s+\w+\s+\d+\s+[\d:]+\s+\S+`, "ls -la文件输出", 0.90},
		{`root:[^:]*:\d+:\d+:`, "/etc/passwd内容", 0.95},
		{`nobody:[^:]*:\d+:\d+:`, "/etc/passwd内容", 0.95},
		{`www-data:[^:]*:\d+:\d+:`, "/etc/passwd内容", 0.95},
		{`Directory of\s+[A-Z]:\\[^\n]+\n\n`, "Windows dir输出", 0.90},
		{`Volume Serial Number is [A-Z0-9-]+`, "Windows vol输出", 0.95},
		{`Linux\s+\S+\s+\d+\.\d+\.\d+`, "uname -a输出", 0.85},
		{`Darwin\s+\S+\s+\d+\.\d+\.\d+`, "macOS uname输出", 0.85},
		{`Windows\s+\S+\s+\[Version`, "Windows版本信息", 0.95},
		{`Microsoft\s+Windows\s+\[Version`, "Windows版本", 0.95},
		{`flag\{[^}]+\}`, "CTF flag格式", 0.99},
		{`FLAG\{[^}]+\}`, "CTF flag格式", 0.99},
		{`ctf\{[^}]+\}`, "CTF flag格式", 0.99},
		{`CTF\{[^}]+\}`, "CTF flag格式", 0.99},
		{`hctf\{[^}]+\}`, "HCTF flag", 0.99},
		{`actf\{[^}]+\}`, "ACTF flag", 0.99},
		{`qwb\{[^}]+\}`, "强网杯 flag", 0.99},
		{`key\{[^}]+\}`, "key格式", 0.90},
		{`secret\{[^}]+\}`, "secret格式", 0.90},
		{`BEGIN\s+RSA\s+PRIVATE\s+KEY`, "RSA私钥泄露", 0.99},
		{`BEGIN\s+PRIVATE\s+KEY`, "私钥泄露", 0.99},
		{`BEGIN\s+OPENSSH\s+PRIVATE\s+KEY`, "SSH私钥泄露", 0.99},
		{`ssh-rsa\s+AAAA`, "SSH公钥", 0.90},
		{`ping\s+statistics`, "ping命令输出", 0.85},
		{`bytes from\s+\S+:`, "ping响应", 0.80},
		{`ttl=\d+`, "ping TTL", 0.75},
		{`HAWKEYE_TEST_\d+`, "HawkEye测试标记", 0.99},
		{`RCE_TEST_MARKER_\d+`, "RCE测试标记", 0.99},
		{`PHP\s+Version`, "phpinfo输出", 0.95},
		{`PHP Version`, "phpinfo输出", 0.95},
		{`phpinfo\(\)`, "phpinfo函数调用", 0.90},
		{`Configuration\s+Command`, "PHP配置信息", 0.85},
		{`Server\s+API`, "PHP Server API", 0.85},
		{`Loaded\s+Configuration\s+File`, "PHP配置文件路径", 0.85},
		{`array\(\d+\)\s+\{`, "PHP var_dump输出", 0.80},
		{`string\(\d+\)\s+"`, "PHP var_dump字符串", 0.80},
		{`int\(\d+\)`, "PHP var_dump整数", 0.75},
		{`bool\(true\)`, "PHP var_dump布尔值", 0.75},
		{`\/\S+\.php`, "PHP文件路径", 0.70},
		{`\/var\/www\/html`, "Web目录路径", 0.80},
		{`\/home\/\w+`, "用户目录路径", 0.70},
		{`Array\s*\(\s*\[`, "PHP数组输出", 0.75},
		{`stdClass\s+Object`, "PHP对象输出", 0.80},
		{`Proto\s+Local\s+Address`, "netstat表头", 0.85},
		{`Active\s+Internet\s+connections`, "netstat输出", 0.85},
		{`USER\s+PID\s+%CPU`, "ps表头", 0.85},
		{`PID\s+TTY\s+TIME`, "ps输出", 0.85},
		{`Tasks:\s+\d+\s+total`, "top任务统计", 0.85},
		{`%Cpu\(s\):`, "CPU使用率", 0.85},
		{`MiB\s+Mem\s+:`, "内存信息", 0.85},
		{`eth\d+:\s+flags`, "网卡信息", 0.80},
		{`inet\s+\d+\.\d+\.\d+\.\d+`, "IP地址", 0.75},
		{`ether\s+[0-9a-f:]+`, "MAC地址", 0.80},
		{`PATH=`, "环境变量PATH", 0.70},
		{`HOME=`, "环境变量HOME", 0.70},
		{`USER=`, "环境变量USER", 0.70},
		{`SHELL=`, "环境变量SHELL", 0.70},
		{`Apache\s+\d+\.\d+`, "Apache版本", 0.85},
		{`nginx/\d+\.\d+`, "Nginx版本", 0.85},
		{`PHP\s+\d+\.\d+`, "PHP版本", 0.85},
		{`mysql\s+Ver`, "MySQL版本", 0.85},
		{`Python\s+\d+\.\d+`, "Python版本", 0.85},
		{`Ruby\s+\d+\.\d+`, "Ruby版本", 0.85},
		{`Java\s+\d+`, "Java版本", 0.85},
		{`Node\.js\s+v?\d+`, "Node.js版本", 0.85},
		{`Docker\s+version`, "Docker版本", 0.85},
		{`git\s+version`, "Git版本", 0.85},
		{`openssl\s+\d+\.\d+`, "OpenSSL版本", 0.85},
	}

	compiledPatterns = make([]compiledPattern, len(patterns))
	for i, p := range patterns {
		compiledPatterns[i] = compiledPattern{
			regex:       regexp.MustCompile(p.pattern),
			description: p.description,
			confidence:  p.confidence,
		}
	}
}

func getCompiledPatterns() []compiledPattern {
	compiledPatternsOnce.Do(initPatterns)
	return compiledPatterns
}

type Detector struct {
	delayThreshold float64
	echoMarkers    []string
	vulnerabilities []types.Vulnerability
	baselines      map[string]*types.BaselineResponse
}

type Option func(*Detector)

func WithDelayThreshold(threshold float64) Option {
	return func(d *Detector) {
		d.delayThreshold = threshold
	}
}

func WithEchoMarkers(markers []string) Option {
	return func(d *Detector) {
		d.echoMarkers = markers
	}
}

func NewDetector(opts ...Option) *Detector {
	d := &Detector{
		delayThreshold: 4.0,
		echoMarkers: []string{
			"RCE_TEST_MARKER_12345",
			"VULN_DETECTED",
			"HAWKEYE_TEST_",
			"RCEHAWKEYE",
			"ECHO_TEST_SUCCESS",
		},
		baselines: make(map[string]*types.BaselineResponse),
	}

	for _, opt := range opts {
		opt(d)
	}

	return d
}

func (d *Detector) SetBaseline(url string, response map[string]interface{}) {
	content, _ := response["content"].(string)
	statusCode, _ := response["status_code"].(int)
	elapsed, _ := response["elapsed"].(float64)

	headers := make(map[string]string)
	if h, ok := response["headers"].(map[string]string); ok {
		headers = h
	}

	d.baselines[url] = &types.BaselineResponse{
		Content:       content,
		StatusCode:    statusCode,
		ContentLength: len(content),
		Elapsed:       elapsed,
		Headers:       headers,
	}
}

func (d *Detector) GetBaseline(url string) *types.BaselineResponse {
	return d.baselines[url]
}

func (d *Detector) DetectTimeBased(baselineTime, responseTime float64, payload types.Payload) bool {
	if payload.ExpectedDelay == 0 {
		return false
	}

	timeDiff := responseTime - baselineTime
	return timeDiff >= max(d.delayThreshold, payload.ExpectedDelay*0.8)
}

func (d *Detector) DetectEchoBased(responseContent string, payload types.Payload, baselineContent string) (bool, string) {
	if payload.ExpectedOutput != "" {
		if strings.Contains(responseContent, payload.ExpectedOutput) {
			if baselineContent != "" && strings.Contains(baselineContent, payload.ExpectedOutput) {
				return false, ""
			}
			return true, "在响应中发现预期输出: " + payload.ExpectedOutput
		}
	}

	for _, marker := range d.echoMarkers {
		if strings.Contains(responseContent, marker) {
			if baselineContent != "" && strings.Contains(baselineContent, marker) {
				continue
			}
			return true, "在响应中发现回显标记: " + marker
		}
	}

	return false, ""
}

func (d *Detector) DetectCommandOutput(responseContent string, baselineContent string) (bool, string) {
	if responseContent == "" {
		return false, ""
	}

	if baselineContent != "" {
		if responseContent == baselineContent {
			return false, ""
		}

		if abs(len(responseContent)-len(baselineContent)) < 10 {
			responseWords := make(map[string]bool)
			for _, w := range strings.Fields(responseContent) {
				responseWords[w] = true
			}
			for _, w := range strings.Fields(baselineContent) {
				delete(responseWords, w)
			}
			if len(responseWords) < 3 {
				return false, ""
			}
		}
	}

	for _, p := range getCompiledPatterns() {
		if p.regex.MatchString(responseContent) {
			if baselineContent != "" {
				if p.regex.MatchString(baselineContent) {
					continue
				}
			}
			return true, "发现高置信度命令输出特征: " + p.description
		}
	}

	mediumPatterns := []struct {
		pattern     string
		description string
	}{
		{`/bin/(ba)?sh`, "shell路径"},
		{`/usr/bin/\w+`, "可执行文件路径"},
		{`/home/\w+/`, "用户目录路径"},
	}

	for _, p := range mediumPatterns {
		matched, _ := regexp.MatchString(p.pattern, responseContent)
		if matched {
			if baselineContent != "" {
				baselineMatched, _ := regexp.MatchString(p.pattern, baselineContent)
				if baselineMatched {
					continue
				}
			}
			return true, "发现可能的命令输出特征: " + p.description
		}
	}

	lowConfidencePatterns := []struct {
		pattern     string
		description string
		confidence  float64
	}{
		{`bin/bash`, "shell路径", 0.30},
		{`bin/sh`, "shell路径", 0.30},
	}

	for _, p := range lowConfidencePatterns {
		matched, _ := regexp.MatchString(p.pattern, responseContent)
		if matched {
			if baselineContent != "" {
				baselineMatched, _ := regexp.MatchString(p.pattern, baselineContent)
				if baselineMatched {
					continue
				}
			}

			if len(responseContent) < 500 {
				continue
			}

			return true, "发现可能的命令输出特征: " + p.description
		}
	}

	return false, ""
}

func (d *Detector) DetectResponseDiff(response map[string]interface{}, baseline *types.BaselineResponse) (bool, string) {
	content, _ := response["content"].(string)
	statusCode, _ := response["status_code"].(int)

	if baseline != nil && statusCode != baseline.StatusCode {
		return true, fmt.Sprintf("状态码变化: %d -> %d", baseline.StatusCode, statusCode)
	}

	contentLen := len(content)
	var baselineLen int
	if baseline != nil {
		baselineLen = baseline.ContentLength
	}

	if baselineLen > 0 {
		diffRatio := float64(abs(contentLen-baselineLen)) / float64(baselineLen)
		if diffRatio > 0.5 {
			return true, fmt.Sprintf("响应长度显著变化: %d -> %d", baselineLen, contentLen)
		}
	}

	if baseline != nil && content != "" && baseline.Content != "" && content != baseline.Content {
		responseWords := make(map[string]bool)
		for _, w := range strings.Fields(content) {
			responseWords[w] = true
		}
		baselineWords := make(map[string]bool)
		for _, w := range strings.Fields(baseline.Content) {
			baselineWords[w] = true
		}

		newWords := make([]string, 0)
		for w := range responseWords {
			if !baselineWords[w] {
				newWords = append(newWords, w)
			}
		}

		if len(newWords) > 5 {
			return true, "响应内容有显著差异，新增内容: " + strings.Join(newWords[:5], ", ")
		}
	}

	return false, ""
}

func (d *Detector) AnalyzeResponse(response map[string]interface{}, p types.Payload, baselineResponse map[string]interface{}) *types.Vulnerability {
	targetURL, _ := response["url"].(string)

	var baseline *types.BaselineResponse
	
	for key, b := range d.baselines {
		if strings.HasPrefix(targetURL, key) {
			baseline = b
			break
		}
	}
	
	if baseline == nil && baselineResponse != nil {
		content, _ := baselineResponse["content"].(string)
		statusCode, _ := baselineResponse["status_code"].(int)
		elapsed, _ := baselineResponse["elapsed"].(float64)
		baseline = &types.BaselineResponse{
			Content:       content,
			StatusCode:    statusCode,
			ContentLength: len(content),
			Elapsed:       elapsed,
		}
	}

	errStr, _ := response["error"].(string)
	elapsed, _ := response["elapsed"].(float64)

	if errStr == "Timeout" || errStr == "context deadline exceeded" {
		if p.PayloadType == types.PayloadTypeTimeBased {
			return d.createVulnerability(
				targetURL,
				"",
				p,
				types.SeverityHigh,
				"请求超时，可能存在时间盲注漏洞",
				"通过时间延迟判断命令是否执行",
			)
		}
		return nil
	}

	if p.PayloadType == types.PayloadTypeTimeBased {
		baselineTime := 0.0
		if baselineResponse != nil {
			if elapsed, ok := baselineResponse["elapsed"].(float64); ok {
				baselineTime = elapsed
			}
		}
		if d.DetectTimeBased(baselineTime, elapsed, p) {
			return d.createVulnerability(
				targetURL,
				"",
				p,
				types.SeverityHigh,
				fmt.Sprintf("响应延迟 %.2f秒，超过阈值 %.2f秒", elapsed, d.delayThreshold),
				"通过sleep/timeout等命令造成延迟",
			)
		}
	}

	if p.PayloadType == types.PayloadTypeEchoBased || p.PayloadType == types.PayloadTypeCodeExec {
		content, _ := response["content"].(string)
		var baselineContent string
		if baselineResponse != nil {
			baselineContent, _ = baselineResponse["content"].(string)
		}

		if content == "" {
			return nil
		}

		if p.ExpectedOutput != "" && strings.Contains(content, p.ExpectedOutput) {
			baselineHasExpected := baselineContent != "" && strings.Contains(baselineContent, p.ExpectedOutput)
			fmt.Printf("[DEBUG] AnalyzeResponse: ExpectedOutput=%s, ContentLen=%d, BaselineLen=%d, BaselineHas=%v\n", 
				p.ExpectedOutput, len(content), len(baselineContent), baselineHasExpected)
			if !baselineHasExpected {
				return d.createVulnerability(
					targetURL,
					"",
					p,
					types.SeverityCritical,
					"在响应中发现预期输出: " + p.ExpectedOutput,
					"直接通过回显获取命令执行结果",
				)
			}
		}

		detected, evidence := d.DetectEchoBased(content, p, baselineContent)
		if detected {
			return d.createVulnerability(
				targetURL,
				"",
				p,
				types.SeverityCritical,
				evidence,
				"直接通过回显获取命令执行结果",
			)
		}

		detected, evidence = d.DetectCommandOutput(content, baselineContent)
		if detected {
			return d.createVulnerability(
				targetURL,
				"",
				p,
				types.SeverityCritical,
				evidence,
				"直接通过回显获取命令执行结果",
			)
		}
		
		if p.PayloadType == types.PayloadTypeCodeExec {
			if len(content) > 0 && len(baselineContent) > 0 {
				lenDiff := len(content) - len(baselineContent)
				if lenDiff > 10 || lenDiff < -10 {
					return d.createVulnerability(
						targetURL,
						"",
						p,
						types.SeverityMedium,
						fmt.Sprintf("响应长度差异: %d -> %d (差异: %d)", len(baselineContent), len(content), lenDiff),
						"响应内容变化可能表明代码被执行",
					)
				}
			}
		}
	}

	return nil
}

func (d *Detector) createVulnerability(target, parameter string, p types.Payload, severity types.Severity, evidence, exploitation string) *types.Vulnerability {
	return &types.Vulnerability{
		Target:       target,
		Parameter:    parameter,
		Payload:      p.Content,
		PayloadType:  string(p.PayloadType),
		Severity:     severity,
		Description:  p.Description,
		Evidence:     evidence,
		Exploitation: exploitation,
		Remediation:  d.getRemediation(p.PayloadType),
		Timestamp:    float64(time.Now().Unix()),
	}
}

func (d *Detector) getRemediation(payloadType types.PayloadType) string {
	remediations := map[types.PayloadType]string{
		types.PayloadTypeTimeBased: "1. 避免直接执行用户输入\n2. 使用参数化查询或预编译语句\n3. 对输入进行严格的白名单验证\n4. 使用最小权限运行应用",
		types.PayloadTypeEchoBased: "1. 禁用命令执行函数或使用安全替代方案\n2. 对所有用户输入进行严格过滤\n3. 使用沙箱环境隔离执行\n4. 实施输入输出编码",
		types.PayloadTypeCodeExec:  "1. 禁用危险的PHP函数(system, exec, shell_exec, passthru等)\n2. 使用disable_functions配置禁用\n3. 对所有用户输入进行严格过滤\n4. 使用最小权限运行应用",
		types.PayloadTypeDNSBased:  "1. 禁止应用发起外部网络请求\n2. 使用DNS解析白名单\n3. 监控异常DNS查询\n4. 实施网络隔离",
		types.PayloadTypeFileBased: "1. 限制文件系统访问权限\n2. 禁止写入Web目录\n3. 使用chroot或容器隔离\n4. 监控文件系统变更",
	}

	if r, ok := remediations[payloadType]; ok {
		return r
	}
	return "实施输入验证和输出编码"
}

func (d *Detector) AddVulnerability(vuln types.Vulnerability) {
	d.vulnerabilities = append(d.vulnerabilities, vuln)
}

func (d *Detector) GetVulnerabilities() []types.Vulnerability {
	return d.vulnerabilities
}

func (d *Detector) GetVulnerabilitiesBySeverity(severity types.Severity) []types.Vulnerability {
	var result []types.Vulnerability
	for _, v := range d.vulnerabilities {
		if v.Severity == severity {
			result = append(result, v)
		}
	}
	return result
}

func (d *Detector) Clear() {
	d.vulnerabilities = nil
	d.baselines = make(map[string]*types.BaselineResponse)
}

func (d *Detector) GetStatistics() map[string]int {
	return map[string]int{
		"total":    len(d.vulnerabilities),
		"critical": len(d.GetVulnerabilitiesBySeverity(types.SeverityCritical)),
		"high":     len(d.GetVulnerabilitiesBySeverity(types.SeverityHigh)),
		"medium":   len(d.GetVulnerabilitiesBySeverity(types.SeverityMedium)),
		"low":      len(d.GetVulnerabilitiesBySeverity(types.SeverityLow)),
		"info":     len(d.GetVulnerabilitiesBySeverity(types.SeverityInfo)),
	}
}

func max(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
