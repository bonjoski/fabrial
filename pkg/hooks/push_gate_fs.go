package hooks

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"
)

func readBoundedRegularFile(filePath string, maxBytes int64) ([]byte, error) {
	parentDir := filepath.Dir(filePath)
	baseName := filepath.Base(filePath)
	parentRoot, err := os.OpenRoot(parentDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = parentRoot.Close() }()
	return readBoundedRoot(parentRoot, baseName, maxBytes)
}

func statExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func scanHighConfidencePrefixes(s string) (string, string) {
	if s == "" {
		return "", ""
	}
	for _, p := range baselineSecretPatterns {
		if match := p.re.FindString(s); match != "" {
			return p.ruleID, redactSecretPrefix(match)
		}
	}
	return "", ""
}

func redactSecretPrefix(s string) string {
	clean := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	runes := []rune(clean)
	if len(runes) < 12 {
		return "****"
	}
	return string(runes[:4]) + "****"
}

func safeRedactedHint(hint string) string {
	clean := sanitizeSingleLineText(hint)
	if strings.HasSuffix(clean, "****") && len([]rune(clean)) <= 8 {
		return clean
	}
	return "****"
}

func isBaselineSecretDotfile(relPath string) bool {
	norm := strings.ToLower(strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(relPath, "\\", "/")), "/"))
	base := path.Base(norm)
	if base == ".env" || strings.HasPrefix(base, ".env.") {
		switch base {
		case ".env.example", ".env.sample", ".env.template", ".env.dist":
			return false
		}
		return true
	}
	switch base {
	case "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", ".npmrc", ".netrc", ".pypirc", ".git-credentials", "credentials.json", "service-account.json":
		return true
	}
	if strings.HasSuffix(base, ".pem") || strings.HasSuffix(base, ".key") || strings.HasSuffix(base, ".p12") || strings.HasSuffix(base, ".pfx") {
		return true
	}
	if strings.HasPrefix(norm, ".aws/") || strings.Contains(norm, "/.aws/") ||
		strings.HasPrefix(norm, ".ssh/") || strings.Contains(norm, "/.ssh/") {
		return true
	}
	return false
}

type baselineIgnoreRule struct {
	segments []string
	negated  bool
}

func parseBaselineIgnoreRules(raw string) []baselineIgnoreRule {
	var out []baselineIgnoreRule
	for _, line := range strings.Split(raw, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		neg := false
		if strings.HasPrefix(t, "!") {
			neg = true
			t = strings.TrimSpace(t[1:])
		}
		t = strings.Trim(strings.ReplaceAll(t, "\\", "/"), "/")
		if t == "" || t == "." {
			continue
		}
		segs := strings.Split(t, "/")
		out = append(out, baselineIgnoreRule{segments: segs, negated: neg})
	}
	return out
}

func hasNegatedBaselineIgnore(rules []baselineIgnoreRule) bool {
	for _, r := range rules {
		if r.negated {
			return true
		}
	}
	return false
}

func matchBaselineIgnore(relPath string, rules []baselineIgnoreRule) bool {
	if len(rules) == 0 {
		return false
	}
	norm := strings.Trim(path.Clean("/"+strings.ReplaceAll(relPath, "\\", "/")), "/")
	if norm == "" || norm == "." {
		return false
	}
	pathSegs := strings.Split(norm, "/")
	ignored := false
	for _, r := range rules {
		for prefixLen := 1; prefixLen <= len(pathSegs); prefixLen++ {
			if matchSegsDP(r.segments, pathSegs[:prefixLen]) {
				ignored = !r.negated
				break
			}
		}
	}
	return ignored
}

func matchSegsDP(pat, target []string) bool {
	m, n := len(pat), len(target)
	prev := make([]bool, n+1)
	curr := make([]bool, n+1)
	prev[0] = true
	for i := 1; i <= m; i++ {
		p := pat[i-1]
		clear(curr)
		if p == "**" {
			curr[0] = prev[0]
			for j := 1; j <= n; j++ {
				curr[j] = prev[j] || curr[j-1]
			}
		} else {
			for j := 1; j <= n; j++ {
				if prev[j-1] {
					if ok, err := path.Match(p, target[j-1]); (err == nil && ok) || p == target[j-1] {
						curr[j] = true
					}
				}
			}
		}
		prev, curr = curr, prev
	}
	return prev[n]
}

// isEscapingSymlink resolves symlink chains component-by-component using a bounded
// 32-hop worklist, rejecting absolute targets containing '..' or leaving canonRoot.
func isEscapingSymlink(canonRoot, relName string) bool {
	cleanRel := strings.TrimPrefix(filepath.ToSlash(relName), "/")
	queue := splitSlashNonEmptyPush(cleanRel)
	acc := canonRoot
	totalHops := 0
	const maxTotalHops = 32

	for len(queue) > 0 {
		seg := queue[0]
		queue = queue[1:]
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if acc == canonRoot {
				return true
			}
			acc = filepath.Dir(acc)
			if !isWithinCanonRoot(canonRoot, acc) {
				return true
			}
			continue
		}
		cand := filepath.Join(acc, seg)
		target, err := os.Readlink(cand)
		if err != nil {
			acc = cand
			continue
		}
		totalHops++
		if totalHops > maxTotalHops {
			return true
		}
		if filepath.IsAbs(target) {
			for _, s := range strings.Split(filepath.ToSlash(target), "/") {
				if s == ".." {
					return true
				}
			}
			prefix := canonRoot + string(filepath.Separator)
			if target != canonRoot && !strings.HasPrefix(target, prefix) {
				return true
			}
			subRel := strings.TrimPrefix(target, prefix)
			if target == canonRoot {
				subRel = ""
			}
			acc = canonRoot
			queue = append(splitSlashNonEmptyPush(filepath.ToSlash(subRel)), queue...)
		} else {
			if filepath.VolumeName(target) != "" || strings.HasPrefix(target, "/") || strings.HasPrefix(target, `\`) {
				return true
			}
			queue = append(splitSlashNonEmptyPush(filepath.ToSlash(target)), queue...)
		}
	}
	return !isWithinCanonRoot(canonRoot, acc)
}

func splitSlashNonEmptyPush(s string) []string {
	raw := strings.Split(s, "/")
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		if p != "" && p != "." {
			out = append(out, p)
		}
	}
	return out
}

func isWithinCanonRoot(canonRoot, candidate string) bool {
	rel, err := filepath.Rel(canonRoot, candidate)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

func readBoundedRoot(root *os.Root, rel string, maxBytes int64) ([]byte, error) {
	preStat, err := root.Stat(rel)
	if err != nil {
		return nil, err
	}
	if !preStat.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	buf, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		clear(buf)
		return nil, err
	}
	if int64(len(buf)) > maxBytes {
		clear(buf)
		return nil, errors.New("baseline file exceeds byte limit")
	}
	return buf, nil
}

type boundedWriter struct {
	buf *bytes.Buffer
	max int
}

func (bw *boundedWriter) Write(p []byte) (int, error) {
	if bw.buf.Len() < bw.max {
		rem := bw.max - bw.buf.Len()
		if len(p) > rem {
			bw.buf.Write(p[:rem])
		} else {
			bw.buf.Write(p)
		}
	}
	return len(p), nil
}
