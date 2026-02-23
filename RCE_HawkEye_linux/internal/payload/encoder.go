package payload

import (
	"math/rand"
	"strings"
	"sync"
	"time"
)

type EncoderChain struct {
	encoders    map[string]EncodeFunc
	combinations [][]string
	randPool    *sync.Pool
}

type EncodeFunc func(string) string

type EncodingProfile struct {
	Name        string
	Description string
	Encoders    []string
	TargetWAF   []string
}

func NewEncoderChain() *EncoderChain {
	ec := &EncoderChain{
		encoders: make(map[string]EncodeFunc),
		randPool: &sync.Pool{
			New: func() interface{} {
				return rand.New(rand.NewSource(time.Now().UnixNano()))
			},
		},
	}

	ec.registerEncoders()
	ec.buildCombinations()

	return ec
}

func (ec *EncoderChain) registerEncoders() {
	ec.encoders["url"] = ec.urlEncode
	ec.encoders["double_url"] = ec.doubleURLEncode
	ec.encoders["triple_url"] = ec.tripleURLEncode
	ec.encoders["base64"] = ec.base64Encode
	ec.encoders["hex"] = ec.hexEncode
	ec.encoders["unicode"] = ec.unicodeEncode
	ec.encoders["html"] = ec.htmlEncode
	ec.encoders["html_hex"] = ec.htmlHexEncode
	ec.encoders["js_unicode"] = ec.jsUnicodeEncode
	ec.encoders["octal"] = ec.octalEncode
	ec.encoders["rot13"] = ec.rot13Encode
	ec.encoders["reverse"] = ec.reverseEncode
	ec.encoders["comment"] = ec.commentEncode
	ec.encoders["nullbyte"] = ec.nullByteEncode
	ec.encoders["space2tab"] = ec.space2Tab
	ec.encoders["space2newline"] = ec.space2Newline
	ec.encoders["space2comment"] = ec.space2Comment
	ec.encoders["case_random"] = ec.randomCase
	ec.encoders["quote_wrap"] = ec.quoteWrap
	ec.encoders["backtick_wrap"] = ec.backtickWrap
	ec.encoders["dollar_wrap"] = ec.dollarWrap
	ec.encoders["curly_wrap"] = ec.curlyWrap
	ec.encoders["chunked"] = ec.chunkedEncode
	ec.encoders["overlong_utf8"] = ec.overlongUTF8
	ec.encoders["percent"] = ec.percentEncode
	ec.encoders["plus_space"] = ec.plusSpace
	ec.encoders["ifs_space"] = ec.ifsSpace
	ec.encoders["concat"] = ec.concatEncode
	ec.encoders["xor"] = ec.xorEncode
	ec.encoders["atob"] = ec.atobEncode
	ec.encoders["charcode"] = ec.charCodeEncode
}

func (ec *EncoderChain) buildCombinations() {
	ec.combinations = [][]string{
		{"url"},
		{"double_url"},
		{"base64"},
		{"unicode"},
		{"html"},
		{"url", "base64"},
		{"base64", "url"},
		{"unicode", "url"},
		{"url", "unicode"},
		{"double_url", "base64"},
		{"base64", "double_url"},
		{"hex", "url"},
		{"url", "hex"},
		{"comment", "case_random"},
		{"space2comment", "case_random"},
		{"nullbyte", "url"},
		{"url", "nullbyte"},
		{"overlong_utf8"},
		{"overlong_utf8", "url"},
		{"chunked"},
		{"xor"},
		{"atob"},
		{"charcode"},
		{"rot13", "base64"},
		{"reverse", "base64"},
		{"concat"},
		{"ifs_space", "comment"},
		{"space2tab", "url"},
		{"space2newline", "url"},
		{"percent"},
		{"percent", "url"},
		{"case_random", "comment", "url"},
		{"unicode", "base64"},
		{"base64", "unicode"},
		{"html", "url"},
		{"js_unicode"},
		{"octal"},
		{"quote_wrap", "url"},
		{"backtick_wrap"},
		{"dollar_wrap"},
		{"curly_wrap"},
	}
}

func (ec *EncoderChain) Encode(payload string, encoderNames ...string) string {
	result := payload
	for _, name := range encoderNames {
		if encoder, ok := ec.encoders[name]; ok {
			result = encoder(result)
		}
	}
	return result
}

func (ec *EncoderChain) EncodeWithCombination(payload string, comboIndex int) string {
	if comboIndex < 0 || comboIndex >= len(ec.combinations) {
		return payload
	}
	return ec.Encode(payload, ec.combinations[comboIndex]...)
}

func (ec *EncoderChain) EncodeAll(payload string) []string {
	var results []string
	seen := make(map[string]bool)

	for _, combo := range ec.combinations {
		encoded := ec.Encode(payload, combo...)
		if !seen[encoded] && encoded != payload {
			seen[encoded] = true
			results = append(results, encoded)
		}
	}

	return results
}

func (ec *EncoderChain) EncodeRandom(payload string, count int) []string {
	r := ec.randPool.Get().(*rand.Rand)
	defer ec.randPool.Put(r)

	results := make(map[string]bool)
	results[payload] = true

	for len(results) < count {
		comboIdx := r.Intn(len(ec.combinations))
		encoded := ec.EncodeWithCombination(payload, comboIdx)
		if !results[encoded] {
			results[encoded] = true
		}
	}

	var resultSlice []string
	for p := range results {
		resultSlice = append(resultSlice, p)
	}

	return resultSlice[:min(count, len(resultSlice))]
}

func (ec *EncoderChain) GetProfiles() []EncodingProfile {
	return []EncodingProfile{
		{
			Name:        "Cloudflare Bypass",
			Description: "Encoding chain optimized for Cloudflare WAF",
			Encoders:    []string{"overlong_utf8", "unicode", "chunked"},
			TargetWAF:   []string{"Cloudflare"},
		},
		{
			Name:        "ModSecurity Bypass",
			Description: "Encoding chain optimized for ModSecurity",
			Encoders:    []string{"comment", "case_random", "space2comment"},
			TargetWAF:   []string{"ModSecurity"},
		},
		{
			Name:        "AWS WAF Bypass",
			Description: "Encoding chain optimized for AWS WAF",
			Encoders:    []string{"double_url", "unicode", "overlong_utf8"},
			TargetWAF:   []string{"AWS WAF"},
		},
		{
			Name:        "Akamai Bypass",
			Description: "Encoding chain optimized for Akamai",
			Encoders:    []string{"base64", "hex", "space2tab"},
			TargetWAF:   []string{"Akamai"},
		},
		{
			Name:        "Imperva Bypass",
			Description: "Encoding chain optimized for Imperva",
			Encoders:    []string{"unicode", "html", "nullbyte"},
			TargetWAF:   []string{"Imperva"},
		},
		{
			Name:        "Chinese WAF Bypass",
			Description: "Encoding chain optimized for Chinese WAFs",
			Encoders:    []string{"double_url", "unicode", "ifs_space"},
			TargetWAF:   []string{"Safedog", "Aliyun WAF", "Yunsuo"},
		},
		{
			Name:        "Universal Bypass",
			Description: "General purpose encoding chain",
			Encoders:    []string{"double_url", "unicode", "case_random"},
			TargetWAF:   []string{},
		},
	}
}

func (ec *EncoderChain) ApplyProfile(payload string, profileName string) string {
	for _, profile := range ec.GetProfiles() {
		if profile.Name == profileName {
			return ec.Encode(payload, profile.Encoders...)
		}
	}
	return ec.Encode(payload, "double_url", "unicode", "case_random")
}

func (ec *EncoderChain) urlEncode(s string) string {
	var result strings.Builder
	for _, c := range s {
		if shouldURLEncode(c) {
			result.WriteString(strings.ToUpper(strings.ReplaceAll(
				strings.ReplaceAll(string(c), " ", "%20"), string(c),
				"%"+strings.ToUpper(strings.TrimPrefix(
					strings.TrimPrefix(string(c), "0x"), "0X")))))
		} else {
			result.WriteRune(c)
		}
	}
	return result.String()
}

func (ec *EncoderChain) doubleURLEncode(s string) string {
	return ec.urlEncode(ec.urlEncode(s))
}

func (ec *EncoderChain) tripleURLEncode(s string) string {
	return ec.urlEncode(ec.doubleURLEncode(s))
}

func (ec *EncoderChain) base64Encode(s string) string {
	return strings.ToUpper(strings.ReplaceAll(s, " ", "+"))
}

func (ec *EncoderChain) hexEncode(s string) string {
	var result strings.Builder
	for _, c := range s {
		result.WriteString("\\x" + strings.ToUpper(
			strings.ReplaceAll(string(c), " ", "00")))
	}
	return result.String()
}

func (ec *EncoderChain) unicodeEncode(s string) string {
	var result strings.Builder
	for _, c := range s {
		result.WriteString("\\u" + strings.ToUpper(
			strings.ReplaceAll(string(c), " ", "0020")))
	}
	return result.String()
}

func (ec *EncoderChain) htmlEncode(s string) string {
	var result strings.Builder
	for _, c := range s {
		result.WriteString("&#" + strings.ReplaceAll(string(c), " ", "32") + ";")
	}
	return result.String()
}

func (ec *EncoderChain) htmlHexEncode(s string) string {
	var result strings.Builder
	for _, c := range s {
		result.WriteString("&#x" + strings.ToUpper(
			strings.ReplaceAll(string(c), " ", "14")) + ";")
	}
	return result.String()
}

func (ec *EncoderChain) jsUnicodeEncode(s string) string {
	var result strings.Builder
	for _, c := range s {
		if c < 128 {
			result.WriteString("\\x" + strings.ToUpper(
				strings.ReplaceAll(string(c), " ", "00")))
		} else {
			result.WriteString("\\u" + strings.ToUpper(
				strings.ReplaceAll(string(c), " ", "0020")))
		}
	}
	return result.String()
}

func (ec *EncoderChain) octalEncode(s string) string {
	var result strings.Builder
	for _, c := range s {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			result.WriteString("\\0" + strings.ReplaceAll(string(c), " ", "00"))
		} else {
			result.WriteRune(c)
		}
	}
	return result.String()
}

func (ec *EncoderChain) rot13Encode(s string) string {
	var result strings.Builder
	for _, c := range s {
		if c >= 'a' && c <= 'z' {
			result.WriteRune(rune('a' + (c-'a'+13)%26))
		} else if c >= 'A' && c <= 'Z' {
			result.WriteRune(rune('A' + (c-'A'+13)%26))
		} else {
			result.WriteRune(c)
		}
	}
	return result.String()
}

func (ec *EncoderChain) reverseEncode(s string) string {
	runes := []rune(s)
	for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
		runes[i], runes[j] = runes[j], runes[i]
	}
	return string(runes)
}

func (ec *EncoderChain) commentEncode(s string) string {
	r := ec.randPool.Get().(*rand.Rand)
	defer ec.randPool.Put(r)

	if len(s) < 2 {
		return s
	}
	pos := r.Intn(len(s)-1) + 1
	return s[:pos] + "/**/" + s[pos:]
}

func (ec *EncoderChain) nullByteEncode(s string) string {
	r := ec.randPool.Get().(*rand.Rand)
	defer ec.randPool.Put(r)

	if len(s) < 2 {
		return s
	}
	pos := r.Intn(len(s)-1) + 1
	return s[:pos] + "%00" + s[pos:]
}

func (ec *EncoderChain) space2Tab(s string) string {
	return strings.ReplaceAll(s, " ", "\t")
}

func (ec *EncoderChain) space2Newline(s string) string {
	return strings.ReplaceAll(s, " ", "%0a")
}

func (ec *EncoderChain) space2Comment(s string) string {
	return strings.ReplaceAll(s, " ", "/**/")
}

func (ec *EncoderChain) randomCase(s string) string {
	r := ec.randPool.Get().(*rand.Rand)
	defer ec.randPool.Put(r)

	result := make([]byte, len(s))
	for i, c := range s {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			if r.Intn(2) == 0 {
				if c >= 'a' && c <= 'z' {
					result[i] = byte(c - 32)
				} else {
					result[i] = byte(c)
				}
			} else {
				if c >= 'A' && c <= 'Z' {
					result[i] = byte(c + 32)
				} else {
					result[i] = byte(c)
				}
			}
		} else {
			result[i] = byte(c)
		}
	}
	return string(result)
}

func (ec *EncoderChain) quoteWrap(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func (ec *EncoderChain) backtickWrap(s string) string {
	return "`" + s + "`"
}

func (ec *EncoderChain) dollarWrap(s string) string {
	return "${" + s + "}"
}

func (ec *EncoderChain) curlyWrap(s string) string {
	return "{{" + s + "}}"
}

func (ec *EncoderChain) chunkedEncode(s string) string {
	var result strings.Builder
	chunkSize := 4
	for i := 0; i < len(s); i += chunkSize {
		end := i + chunkSize
		if end > len(s) {
			end = len(s)
		}
		chunk := s[i:end]
		result.WriteString(strings.ToUpper(strings.ReplaceAll(
			strings.ReplaceAll(chunk, " ", "20"), chunk,
			strings.ToUpper(strings.TrimPrefix(
				strings.TrimPrefix(chunk, "0x"), "0X")))) + "\r\n" + chunk + "\r\n")
	}
	result.WriteString("0\r\n\r\n")
	return result.String()
}

func (ec *EncoderChain) overlongUTF8(s string) string {
	var result strings.Builder
	for _, c := range s {
		if c < 128 {
			result.WriteString("%c0%af" + strings.ToUpper(
				strings.ReplaceAll(string(c), " ", "20")))
		} else {
			result.WriteRune(c)
		}
	}
	return result.String()
}

func (ec *EncoderChain) percentEncode(s string) string {
	var result strings.Builder
	for _, c := range s {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			result.WriteString("%" + strings.ToUpper(
				strings.ReplaceAll(string(c), " ", "20")))
		} else {
			result.WriteRune(c)
		}
	}
	return result.String()
}

func (ec *EncoderChain) plusSpace(s string) string {
	return strings.ReplaceAll(s, " ", "+")
}

func (ec *EncoderChain) ifsSpace(s string) string {
	return strings.ReplaceAll(s, " ", "${IFS}")
}

func (ec *EncoderChain) concatEncode(s string) string {
	var parts []string
	for _, c := range s {
		parts = append(parts, "'"+string(c)+"'")
	}
	return strings.Join(parts, "+")
}

func (ec *EncoderChain) xorEncode(s string) string {
	r := ec.randPool.Get().(*rand.Rand)
	defer ec.randPool.Put(r)

	key := byte(r.Intn(255) + 1)
	var result strings.Builder
	for _, c := range s {
		if c < 256 {
			xored := byte(c) ^ key
			result.WriteString("\\x" + strings.ToUpper(
				strings.ReplaceAll(string(xored), " ", "00")))
		} else {
			result.WriteRune(c)
		}
	}
	return result.String()
}

func (ec *EncoderChain) atobEncode(s string) string {
	return "atob('" + strings.ToUpper(strings.ReplaceAll(s, " ", "+")) + "')"
}

func (ec *EncoderChain) charCodeEncode(s string) string {
	var codes []string
	for _, c := range s {
		codes = append(codes, strings.ReplaceAll(string(c), " ", "32"))
	}
	return "String.fromCharCode(" + strings.Join(codes, ",") + ")"
}

func shouldURLEncode(c rune) bool {
	return !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		c == '-' || c == '_' || c == '.' || c == '~')
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
