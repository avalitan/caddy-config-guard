package routeguard

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

func requireSubroute(fields map[string]any, _ Scope) error {
	if _, exists := fields["routes"]; !exists || !onlyFields(fields, "handler", "@id", "routes") {
		return fmt.Errorf("subroute requires a routes array")
	}
	return nil
}

func validateStaticResponse(fields map[string]any, _ Scope) error {
	if !onlyFields(fields, "handler", "@id", "status_code", "body") {
		return fmt.Errorf("unsupported static response field")
	}
	if status, present := fields["status_code"]; present && !integer(status, 200, 599) {
		return fmt.Errorf("invalid static response status")
	}
	if raw, present := fields["body"]; present {
		body, ok := raw.(string)
		if !ok || !literal(body) {
			return fmt.Errorf("static response body must be literal")
		}
	}
	return nil
}

func validateReverseProxy(fields map[string]any, scope Scope) error {
	if !onlyFields(fields, "handler", "@id", "transport", "upstreams", "load_balancing", "health_checks") {
		return fmt.Errorf("unsupported reverse proxy field")
	}
	if err := validateTransport(fields["transport"], scope); err != nil {
		return err
	}
	upstreams, ok := fields["upstreams"].([]any)
	if !ok || len(upstreams) == 0 {
		return fmt.Errorf("reverse proxy requires authorized static upstreams")
	}
	seen := make(map[string]bool)
	for _, raw := range upstreams {
		upstream, ok := raw.(map[string]any)
		if !ok || !onlyFields(upstream, "dial", "max_requests") {
			return fmt.Errorf("unsupported upstream field")
		}
		dial, _ := upstream["dial"].(string)
		if path, unix := strings.CutPrefix(dial, "unix/"); unix {
			transport := fields["transport"].(map[string]any)
			_, hasTLS := transport["tls"]
			if scope.Advanced || hasTLS || scope.AllowUnix == nil || !scope.AllowUnix(path) {
				return fmt.Errorf("Unix socket is denied by destination policy")
			}
		} else {
			address, err := netip.ParseAddrPort(dial)
			if err != nil || address.Addr().Zone() != "" || address.Port() == 0 ||
				address.Addr().IsUnspecified() || address.Addr().IsMulticast() || address.Addr().IsLinkLocalUnicast() ||
				address.Addr().Unmap() == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
				return fmt.Errorf("upstream must use a literal IP and port")
			}
			address = netip.AddrPortFrom(address.Addr().Unmap(), address.Port())
			if scope.AllowDial == nil || !scope.AllowDial(address) {
				return fmt.Errorf("upstream is denied by destination policy")
			}
			dial = address.String()
		}
		if seen[dial] {
			return fmt.Errorf("duplicate upstream")
		}
		seen[dial] = true
		if limit, present := upstream["max_requests"]; present && !integer(limit, 1, 10000) {
			return fmt.Errorf("invalid upstream request limit")
		}
	}
	if _, ok := proxyBalancer(fields); !ok {
		return fmt.Errorf("unrecognized or unsafe balancing policy")
	}
	if raw, present := fields["health_checks"]; present && !passiveHealthTemplate(raw) {
		return fmt.Errorf("unsupported health check configuration")
	}
	return nil
}

func validateTransport(raw any, scope Scope) error {
	transport, ok := raw.(map[string]any)
	if !ok || !onlyFields(transport, "protocol", "network_proxy", "tls") || transport["protocol"] != "http" {
		return fmt.Errorf("unsupported reverse proxy transport")
	}
	proxy, ok := transport["network_proxy"].(map[string]any)
	if !ok || len(proxy) != 1 || proxy["from"] != "none" {
		return fmt.Errorf("reverse proxy requires a direct connection")
	}
	protocol := "http"
	if raw, present := transport["tls"]; present {
		protocol = "https"
		tls, ok := raw.(map[string]any)
		name, _ := tls["server_name"].(string)
		if !ok || len(tls) != 1 || name == "" || !literal(name) || scope.AllowTLSName == nil || !scope.AllowTLSName(name) {
			return fmt.Errorf("HTTPS requires an approved verification name")
		}
	}
	if scope.AllowProtocol == nil || !scope.AllowProtocol(protocol) {
		return fmt.Errorf("upstream protocol is denied")
	}
	return nil
}

func knownBalancer(name string) bool {
	return name == "round_robin" || name == "random"
}

func proxyBalancer(fields map[string]any) (string, bool) {
	raw, present := fields["load_balancing"]
	if !present {
		return "random", true
	}
	balance, ok := raw.(map[string]any)
	policy, valid := balance["selection_policy"].(map[string]any)
	name, _ := policy["policy"].(string)
	return name, ok && valid && len(balance) == 1 && len(policy) == 1 && knownBalancer(name)
}

func passiveHealthTemplate(raw any) bool {
	checks, ok := raw.(map[string]any)
	passive, valid := checks["passive"].(map[string]any)
	status, statusOK := passive["unhealthy_status"].([]any)
	return ok && valid && statusOK && len(checks) == 1 && len(passive) == 3 && passive["fail_duration"] == "10s" &&
		integer(passive["max_fails"], 1, 1) && len(status) == 1 && integer(status[0], 5, 5)
}

func (p Policy) checkProxy(fields map[string]any) error {
	balancer, _ := proxyBalancer(fields)
	if p.AllowedBalancers != nil && !slices.Contains(p.AllowedBalancers, balancer) {
		return fmt.Errorf("balancer excluded by policy")
	}
	if upstreams := fields["upstreams"].([]any); p.MaxUpstreams > 0 && len(upstreams) > p.MaxUpstreams {
		return fmt.Errorf("upstream count exceeds policy limit")
	}
	return nil
}

func integer(raw any, min, max int64) bool {
	number, ok := raw.(json.Number)
	if !ok {
		return false
	}
	n, err := number.Int64()
	return err == nil && n >= min && n <= max
}
