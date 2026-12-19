package gateway

import (
	"errors"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

const (
	maxDNSLabelLength = 63
	maxDNSNameLength  = 253
)

// HostRoute holds the parsed Mode A subdomain data-plane target (`<port>-<vm_id>.<domain>`).
type HostRoute struct {
	VmID       string
	TargetPort int
}

// NormalizeProxyDomains canonicalizes and orders proxy domains longest-first so more specific
// suffixes match before shorter parent suffixes.
func NormalizeProxyDomains(domains []string) []string {
	seen := make(map[string]struct{}, len(domains))
	out := make([]string, 0, len(domains))
	for _, raw := range domains {
		d := strings.TrimSpace(strings.ToLower(raw))
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		d = strings.TrimSuffix(d, ".")
		if d == "" || len(d) > maxDNSNameLength {
			continue
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	return out
}

// ParseRequestHostRoute inspects an HTTP request (either regular Host or CONNECT authority)
// against configured Mode A proxy domains.
func ParseRequestHostRoute(r *http.Request, domains []string) (*HostRoute, error) {
	if len(domains) == 0 {
		return nil, nil
	}
	if r.Method == http.MethodConnect {
		// Per RFC 9110 and AgentENV connect.go, prefer r.URL.Host (the literal CONNECT request-target).
		authority := ""
		if r.URL != nil {
			authority = strings.TrimSpace(r.URL.Host)
		}
		if authority == "" {
			authority = strings.TrimSpace(r.Host)
		}
		return parseHostRoute(authority, domains)
	}
	return parseHostRoute(r.Host, domains)
}

func parseHostRoute(rawHost string, domains []string) (*HostRoute, error) {
	host := normalizeRequestHost(rawHost)
	if host == "" {
		return nil, nil
	}
	for _, domain := range domains {
		if host == domain {
			return nil, nil
		}
		suffix := "." + domain
		if !strings.HasSuffix(host, suffix) {
			continue
		}
		label := strings.TrimSuffix(host, suffix)
		if label == "" || strings.Contains(label, ".") || !strings.Contains(label, "-") {
			continue
		}
		if len(label) > maxDNSLabelLength {
			return nil, errors.New("invalid vm data-plane host: label exceeds 63 bytes")
		}
		portText, vmID, _ := strings.Cut(label, "-")
		if vmID == "" || !isValidDNSLabel(vmID) {
			return nil, errors.New("invalid vm data-plane host: vm id is invalid")
		}
		port, err := strconv.Atoi(portText)
		if err != nil || port <= 0 || port > 65535 {
			return nil, errors.New("invalid vm data-plane host: target port out of range")
		}
		return &HostRoute{
			VmID:       vmID,
			TargetPort: port,
		}, nil
	}
	return nil, nil
}

func normalizeRequestHost(raw string) string {
	h := strings.TrimSpace(raw)
	if h == "" {
		return ""
	}
	if parsed, _, err := net.SplitHostPort(h); err == nil {
		h = parsed
	}
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if net.ParseIP(h) != nil {
		return ""
	}
	return h
}

func isValidDNSLabel(s string) bool {
	if s == "" || len(s) > maxDNSLabelLength {
		return false
	}
	if s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
		if !ok {
			return false
		}
	}
	return true
}
