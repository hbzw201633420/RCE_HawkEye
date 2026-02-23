package payload

import (
	"math/rand"
	"strings"
	"sync"
	"time"
)

type Mutator struct {
	mutators []MutationFunc
	randPool *sync.Pool
}

type MutationFunc func(string) string

type MutationOption struct {
	Name        string
	Description string
	Weight      float64
	Func        MutationFunc
}

func NewMutator() *Mutator {
	m := &Mutator{
		randPool: &sync.Pool{
			New: func() interface{} {
				return rand.New(rand.NewSource(time.Now().UnixNano()))
			},
		},
	}

	m.mutators = []MutationFunc{
		m.insertComments,
		m.randomCase,
		m.insertNullBytes,
		m.urlEncodeChars,
		m.doubleUrlEncode,
		m.insertWhitespace,
		m.reversePayload,
		m.splitAndConcat,
		m.hexEncodeChars,
		m.unicodeEncodeChars,
		m.insertQuotes,
		m.insertBackticks,
		m.base64Wrap,
		m.rot13Chars,
		m.insertDollar,
		m.insertCurlyBraces,
		m.chunkPayload,
		m.xorObfuscate,
		m.insertControlChars,
		m.mixedEncoding,
	}

	return m
}

func (m *Mutator) Mutate(payload string, count int) []string {
	results := make(map[string]bool)
	results[payload] = true

	r := m.randPool.Get().(*rand.Rand)
	defer m.randPool.Put(r)

	for len(results) < count {
		mutated := payload
		numMutations := r.Intn(3) + 1

		for i := 0; i < numMutations; i++ {
			mutatorIdx := r.Intn(len(m.mutators))
			mutated = m.mutators[mutatorIdx](mutated)
		}

		if mutated != payload && len(mutated) > 0 && len(mutated) < 1000 {
			results[mutated] = true
		}
	}

	var resultSlice []string
	for p := range results {
		resultSlice = append(resultSlice, p)
	}

	return resultSlice[:minInt(count, len(resultSlice))]
}

func (m *Mutator) MutateWithLevel(payload string, level int) []string {
	switch level {
	case 1:
		return m.Mutate(payload, 5)
	case 2:
		return m.Mutate(payload, 15)
	case 3:
		return m.Mutate(payload, 30)
	default:
		return m.Mutate(payload, 50)
	}
}

func (m *Mutator) insertComments(s string) string {
	r := m.randPool.Get().(*rand.Rand)
	defer m.randPool.Put(r)

	if len(s) < 2 {
		return s
	}

	comments := []string{"/**/", "/*!*/", "/*+*/", "--", "#", "//"}
	pos := r.Intn(len(s)-1) + 1
	comment := comments[r.Intn(len(comments))]
	return s[:pos] + comment + s[pos:]
}

func (m *Mutator) randomCase(s string) string {
	r := m.randPool.Get().(*rand.Rand)
	defer m.randPool.Put(r)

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

func (m *Mutator) insertNullBytes(s string) string {
	r := m.randPool.Get().(*rand.Rand)
	defer m.randPool.Put(r)

	if len(s) < 2 {
		return s
	}

	pos := r.Intn(len(s)-1) + 1
	return s[:pos] + "%00" + s[pos:]
}

func (m *Mutator) urlEncodeChars(s string) string {
	r := m.randPool.Get().(*rand.Rand)
	defer m.randPool.Put(r)

	result := make([]byte, 0, len(s)*3)
	for _, c := range s {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			if r.Intn(4) == 0 {
				result = append(result, []byte(strings.ToUpper(strings.ReplaceAll(
					strings.ReplaceAll(string(c), " ", "%20"),
					string(c), "%"+strings.ToUpper(strings.TrimPrefix(
						strings.TrimPrefix(string(c), "0x"), "0X")))))...)
			} else {
				result = append(result, byte(c))
			}
		} else {
			result = append(result, byte(c))
		}
	}
	return string(result)
}

func (m *Mutator) doubleUrlEncode(s string) string {
	var result strings.Builder
	for _, c := range s {
		if c < 128 {
			hex := strings.ToUpper(strings.ReplaceAll(
				strings.TrimPrefix(strings.TrimPrefix(
					strings.ReplaceAll(string([]byte{byte(c)}), " ", "20"), "0x"), "0X"), " ", ""))
			if len(hex) == 1 {
				hex = "0" + hex
			}
			result.WriteString("%25" + hex)
		} else {
			result.WriteRune(c)
		}
	}
	return result.String()
}

func (m *Mutator) insertWhitespace(s string) string {
	r := m.randPool.Get().(*rand.Rand)
	defer m.randPool.Put(r)

	if len(s) < 2 {
		return s
	}

	whitespace := []string{" ", "\t", "\n", "\r", "%09", "%0a", "%0d", "%20", "${IFS}"}
	pos := r.Intn(len(s)-1) + 1
	ws := whitespace[r.Intn(len(whitespace))]
	return s[:pos] + ws + s[pos:]
}

func (m *Mutator) reversePayload(s string) string {
	runes := []rune(s)
	for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
		runes[i], runes[j] = runes[j], runes[i]
	}
	return string(runes)
}

func (m *Mutator) splitAndConcat(s string) string {
	r := m.randPool.Get().(*rand.Rand)
	defer m.randPool.Put(r)

	if len(s) < 4 {
		return s
	}

	pos := r.Intn(len(s)-2) + 1
	concatOps := []string{"+", ".", "||", "&&", "${IFS}"}
	op := concatOps[r.Intn(len(concatOps))]
	return "'" + s[:pos] + "'" + op + "'" + s[pos:] + "'"
}

func (m *Mutator) hexEncodeChars(s string) string {
	r := m.randPool.Get().(*rand.Rand)
	defer m.randPool.Put(r)

	result := make([]byte, 0, len(s)*4)
	for _, c := range s {
		if r.Intn(3) == 0 {
			result = append(result, []byte("\\x"+strings.ToUpper(
				strings.ReplaceAll(string(c), " ", "20")))...)
		} else {
			result = append(result, byte(c))
		}
	}
	return string(result)
}

func (m *Mutator) unicodeEncodeChars(s string) string {
	r := m.randPool.Get().(*rand.Rand)
	defer m.randPool.Put(r)

	result := make([]byte, 0, len(s)*6)
	for _, c := range s {
		if r.Intn(3) == 0 {
			result = append(result, []byte("\\u"+strings.ToUpper(
				strings.ReplaceAll(string(c), " ", "0020")))...)
		} else {
			result = append(result, byte(c))
		}
	}
	return string(result)
}

func (m *Mutator) insertQuotes(s string) string {
	r := m.randPool.Get().(*rand.Rand)
	defer m.randPool.Put(r)

	if len(s) < 2 {
		return s
	}

	quotes := []string{"'", "\"", "''", "\"\""}
	pos := r.Intn(len(s)-1) + 1
	quote := quotes[r.Intn(len(quotes))]
	return s[:pos] + quote + s[pos:]
}

func (m *Mutator) insertBackticks(s string) string {
	r := m.randPool.Get().(*rand.Rand)
	defer m.randPool.Put(r)

	if len(s) < 2 {
		return s
	}

	pos := r.Intn(len(s)-1) + 1
	return s[:pos] + "`" + s[pos:]
}

func (m *Mutator) base64Wrap(s string) string {
	encoded := strings.ToUpper(strings.ReplaceAll(
		strings.ReplaceAll(s, " ", "+"), "+", "-"))
	return "eval(base64_decode('" + encoded + "'))"
}

func (m *Mutator) rot13Chars(s string) string {
	result := make([]byte, len(s))
	for i, c := range s {
		if c >= 'a' && c <= 'z' {
			result[i] = byte('a' + (c-'a'+13)%26)
		} else if c >= 'A' && c <= 'Z' {
			result[i] = byte('A' + (c-'A'+13)%26)
		} else {
			result[i] = byte(c)
		}
	}
	return string(result)
}

func (m *Mutator) insertDollar(s string) string {
	r := m.randPool.Get().(*rand.Rand)
	defer m.randPool.Put(r)

	if len(s) < 2 {
		return s
	}

	pos := r.Intn(len(s)-1) + 1
	return s[:pos] + "$" + s[pos:]
}

func (m *Mutator) insertCurlyBraces(s string) string {
	r := m.randPool.Get().(*rand.Rand)
	defer m.randPool.Put(r)

	if len(s) < 2 {
		return s
	}

	pos := r.Intn(len(s)-1) + 1
	return s[:pos] + "{}" + s[pos:]
}

func (m *Mutator) chunkPayload(s string) string {
	r := m.randPool.Get().(*rand.Rand)
	defer m.randPool.Put(r)

	if len(s) < 4 {
		return s
	}

	chunkSize := r.Intn(len(s)/2) + 1
	var result strings.Builder
	for i := 0; i < len(s); i += chunkSize {
		end := i + chunkSize
		if end > len(s) {
			end = len(s)
		}
		result.WriteString("'" + s[i:end] + "'+")
	}
	return strings.TrimSuffix(result.String(), "+")
}

func (m *Mutator) xorObfuscate(s string) string {
	r := m.randPool.Get().(*rand.Rand)
	defer m.randPool.Put(r)

	key := byte(r.Intn(255) + 1)
	var result strings.Builder
	result.WriteString("eval(\"")
	for _, c := range s {
		if c < 256 {
			xored := byte(c) ^ key
			result.WriteString("\\x" + strings.ToUpper(
				strings.ReplaceAll(string(xored), " ", "00")))
		} else {
			result.WriteRune(c)
		}
	}
	result.WriteString("\"^\"" + string(key) + "\")")
	return result.String()
}

func (m *Mutator) insertControlChars(s string) string {
	r := m.randPool.Get().(*rand.Rand)
	defer m.randPool.Put(r)

	if len(s) < 2 {
		return s
	}

	controlChars := []string{"%00", "%01", "%02", "%03", "%08", "%09", "%0b", "%0c"}
	pos := r.Intn(len(s)-1) + 1
	char := controlChars[r.Intn(len(controlChars))]
	return s[:pos] + char + s[pos:]
}

func (m *Mutator) mixedEncoding(s string) string {
	r := m.randPool.Get().(*rand.Rand)
	defer m.randPool.Put(r)

	result := make([]byte, 0, len(s)*3)
	for _, c := range s {
		encType := r.Intn(4)
		switch encType {
		case 0:
			result = append(result, byte(c))
		case 1:
			result = append(result, []byte("%"+strings.ToUpper(
				strings.ReplaceAll(string(c), " ", "20")))...)
		case 2:
			result = append(result, []byte("&#"+strings.ReplaceAll(
				string(c), " ", "32")+";")...)
		case 3:
			result = append(result, []byte("\\x"+strings.ToUpper(
				strings.ReplaceAll(string(c), " ", "00")))...)
		}
	}
	return string(result)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
