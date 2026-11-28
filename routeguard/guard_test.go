package routeguard

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestRejectsUnsafeConfigurationEvenWhenAllowlisted(t *testing.T) {
	scope := Scope{
		RouteHosts:    map[string]string{"gate~http~root": "site.example.test"},
		ReservedIDs:   map[string]bool{"gate~http~reserved": true},
		AllowNestedID: func(id string) bool { return strings.HasPrefix(id, "gate~http~") },
		HasHandler:    func(string) bool { return true },
		AllowDial:     func(address netip.AddrPort) bool { return address == netip.MustParseAddrPort("192.0.2.10:8080") },
		AllowProtocol: func(protocol string) bool { return protocol == "http" },
	}
	policy := Policy{AllowedHandlers: []string{"reverse_proxy", "subroute", "static_response", "fixture_unknown"}}
	const proxy = `{"handler":"reverse_proxy","transport":{"protocol":"http","network_proxy":{"from":"none"}},"upstreams":[{"dial":"192.0.2.10:8080"}]}`
	for _, tt := range []struct {
		name    string
		handler string
		want    bool
	}{
		{"static upstream", proxy, true},
		{"nested path", `{"handler":"subroute","routes":[{"@id":"gate~http~nested","match":[{"path":["/status"]}],"handle":[{"handler":"static_response","status_code":204}]}]}`, true},
		{"duplicate nested ID", `{"handler":"subroute","routes":[{"@id":"gate~http~root","handle":[{"handler":"static_response"}]}]}`, false},
		{"unmanaged nested ID", `{"handler":"subroute","routes":[{"@id":"gate~http~reserved","handle":[{"handler":"static_response"}]}]}`, false},
		{"foreign nested ID", `{"handler":"subroute","routes":[{"@id":"outside","handle":[{"handler":"static_response"}]}]}`, false},
		{"unsafe nested module", `{"handler":"subroute","routes":[{"handle":[{"handler":"fixture_unknown"}]}]}`, false},
		{"nested host", `{"handler":"subroute","routes":[{"match":[{"host":["site.example.test"]}],"handle":[{"handler":"static_response"}]}]}`, false},
		{"unsafe field", strings.Replace(proxy, `"upstreams":`, `"dynamic_upstreams":{},"upstreams":`, 1), false},
		{"unexpected Unix socket", strings.Replace(proxy, "192.0.2.10:8080", "unix//tmp/fixture.sock", 1), false},
		{"unapproved destination", strings.Replace(proxy, "192.0.2.10:8080", "198.51.100.10:8080", 1), false},
		{"unexpected port", strings.Replace(proxy, "192.0.2.10:8080", "192.0.2.10:8081", 1), false},
		{"network proxy", strings.Replace(proxy, "none", "fixture", 1), false},
		{"TLS field", strings.Replace(proxy, `"protocol":"http"`, `"protocol":"http","tls":{"insecure_skip_verify":true}`, 1), false},
		{"dynamic body", `{"handler":"static_response","body":"{fixture}"}`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := Validate(testRoute(t, tt.handler), scope, policy)
			if (err == nil) != tt.want {
				t.Fatalf("validation returned %v, want accepted=%t", err, tt.want)
			}
		})
	}
	if err := policy.Check(scope.HasHandler); err == nil {
		t.Fatal("invalid allowlist passed policy compilation")
	}
	if err := Validate(testRoute(t, proxy), scope, Policy{DeniedFields: map[string][]string{"reverse_proxy": {"upstreams"}}}); err == nil {
		t.Fatal("denied field passed")
	}
	if err := Validate(testRoute(t, proxy), scope, Policy{AllowedBalancers: []string{"round_robin"}}); err == nil {
		t.Fatal("implicit default balancer bypassed policy")
	}
}

func TestCompiledHandlerRegistrationStillRequiresPolicyAndSchema(t *testing.T) {
	const module = "fixture_compiled"
	validator := HandlerValidator{
		Validate: func(fields map[string]any, _ Scope) error {
			if !onlyFields(fields, "handler", "approved") || fields["approved"] != true {
				return fmt.Errorf("unapproved fixture setting")
			}
			return nil
		},
	}
	if err := RegisterHandler(module, validator); err != nil {
		t.Fatal(err)
	}
	if err := RegisterHandler(module, validator); err == nil {
		t.Fatal("replaced a registered validator")
	}
	scope := Scope{
		Advanced:   true,
		RouteHosts: map[string]string{"gate~http~root": "site.example.test"},
		HasHandler: func(name string) bool { return name == module },
	}
	policy := Policy{AllowedHandlers: []string{module}}
	if err := policy.Check(scope.HasHandler); err != nil {
		t.Fatal(err)
	}
	if err := Validate(testRoute(t, `{"handler":"fixture_compiled","approved":true}`), scope, policy); err != nil {
		t.Fatal(err)
	}
	if err := Validate(testRoute(t, `{"handler":"fixture_compiled","approved":false}`), scope, policy); err == nil {
		t.Fatal("allowlist bypassed the compiled validator")
	}
	if err := Validate(testRoute(t, `{"handler":"fixture_compiled","approved":true}`), scope, Policy{}); err == nil {
		t.Fatal("advanced handler bypassed the allowlist")
	}
	scope.HasHandler = func(string) bool { return false }
	if err := Validate(testRoute(t, `{"handler":"fixture_compiled","approved":true}`), scope, policy); err == nil {
		t.Fatal("uninstalled handler passed")
	}
}

func testRoute(t *testing.T, handler string) []any {
	t.Helper()
	var routes []any
	body := `[{"@id":"gate~http~root","match":[{"host":["site.example.test"]}],"terminal":true,"handle":[` + handler + `]}]`
	if err := json.Unmarshal([]byte(body), &routes); err != nil {
		t.Fatal(err)
	}
	return routes
}
