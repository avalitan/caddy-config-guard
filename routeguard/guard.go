// Package routeguard validates HTTP routes before a trusted caller publishes
// them to Caddy. Authorization and ownership come from the calling application.
package routeguard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
)

type Policy struct {
	AllowedHandlers  []string            `json:"allowed_handlers,omitempty"`
	DeniedFields     map[string][]string `json:"denied_fields,omitempty"`
	AllowedBalancers []string            `json:"allowed_balancers,omitempty"`
	MaxUpstreams     int                 `json:"max_upstreams,omitempty"`
}

type Scope struct {
	RouteHosts    map[string]string
	ReservedIDs   map[string]bool
	AllowNestedID func(string) bool
	HasHandler    func(string) bool
	AllowDial     func(netip.AddrPort) bool
	AllowUnix     func(string) bool
	AllowProtocol func(string) bool
	AllowTLSName  func(string) bool
	Advanced      bool
}

// HandlerValidator checks the module's entire accepted schema. NestedRoutes
// identifies fields containing child HTTP routes, which are validated by the
// registry. An extension must reject any other nested module configuration
// unless it validates every permitted shape itself.
type HandlerValidator struct {
	Validate     func(fields map[string]any, scope Scope) error
	NestedRoutes []string
}

var registry = struct {
	sync.RWMutex
	handlers map[string]HandlerValidator
}{handlers: map[string]HandlerValidator{
	"reverse_proxy":   {Validate: validateReverseProxy},
	"static_response": {Validate: validateStaticResponse},
	"subroute":        {Validate: requireSubroute, NestedRoutes: []string{"routes"}},
}}

// RegisterHandler allows a trusted Go plugin to supply a semantic validator at
// initialization. A name cannot replace a built-in or an earlier validator.
func RegisterHandler(name string, validator HandlerValidator) error {
	if name == "" || validator.Validate == nil {
		return fmt.Errorf("handler name and semantic validator are required")
	}
	registry.Lock()
	defer registry.Unlock()
	if _, exists := registry.handlers[name]; exists {
		return fmt.Errorf("handler validator already registered for %q", name)
	}
	validator.NestedRoutes = append([]string(nil), validator.NestedRoutes...)
	registry.handlers[name] = validator
	return nil
}

func lookup(name string) (HandlerValidator, bool) {
	registry.RLock()
	defer registry.RUnlock()
	validator, ok := registry.handlers[name]
	return validator, ok
}

func (p Policy) Check(hasHandler func(string) bool) error {
	if p.MaxUpstreams < 0 {
		return fmt.Errorf("max_upstreams must be nonnegative")
	}
	checkHandler := func(name string) error {
		if _, ok := lookup(name); !ok || hasHandler == nil || !hasHandler(name) {
			return fmt.Errorf("handler %q requires a compiled module and semantic validator", name)
		}
		return nil
	}
	for _, name := range p.AllowedHandlers {
		if err := checkHandler(name); err != nil {
			return err
		}
	}
	for name, fields := range p.DeniedFields {
		if err := checkHandler(name); err != nil {
			return err
		}
		for _, field := range fields {
			if field == "" {
				return fmt.Errorf("denied field cannot be empty")
			}
		}
	}
	for _, name := range p.AllowedBalancers {
		if !knownBalancer(name) {
			return fmt.Errorf("unrecognized balancing policy %q", name)
		}
	}
	return nil
}

func Validate(routes []any, scope Scope, policy Policy) error {
	// Normalize typed server-generated lists and numbers to the same shape as
	// strict JSON parsed by the caller.
	body, err := json.Marshal(routes)
	if err != nil {
		return fmt.Errorf("cannot encode route configuration")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	var normalized []any
	if err := decoder.Decode(&normalized); err != nil {
		return fmt.Errorf("cannot decode route configuration")
	}
	v := validation{scope: scope, policy: policy, seen: make(map[string]bool)}
	if err := v.checkIDs(normalized, 0); err != nil {
		return err
	}
	return v.routes(normalized, true)
}

type validation struct {
	scope  Scope
	policy Policy
	seen   map[string]bool
}

func (v validation) checkIDs(value any, depth int) error {
	if depth > 32 {
		return fmt.Errorf("route configuration exceeds nesting limit")
	}
	switch node := value.(type) {
	case []any:
		for _, item := range node {
			if err := v.checkIDs(item, depth+1); err != nil {
				return err
			}
		}
	case map[string]any:
		if raw, exists := node["@id"]; exists {
			id, ok := raw.(string)
			_, generated := v.scope.RouteHosts[id]
			if !ok || id == "" || v.seen[id] || v.scope.ReservedIDs[id] ||
				(!generated && (v.scope.AllowNestedID == nil || !v.scope.AllowNestedID(id))) {
				return fmt.Errorf("configuration ID is duplicate, reserved, or outside the authorized scope")
			}
			v.seen[id] = true
		}
		for _, item := range node {
			if err := v.checkIDs(item, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func (v validation) routes(value any, root bool) error {
	routes, ok := value.([]any)
	if !ok {
		return fmt.Errorf("expected a route array")
	}
	for _, item := range routes {
		route, ok := item.(map[string]any)
		if !ok || !onlyFields(route, "@id", "match", "terminal", "handle") {
			return fmt.Errorf("unsupported route fields")
		}
		if terminal, present := route["terminal"]; present {
			if _, ok := terminal.(bool); !ok {
				return fmt.Errorf("invalid terminal flag")
			}
		}
		if root {
			id, _ := route["@id"].(string)
			host, owned := v.scope.RouteHosts[id]
			if !owned || route["terminal"] != true || !exactHostMatcher(route["match"], host) {
				return fmt.Errorf("route requires its generated ID and exact host matcher")
			}
		} else if match, present := route["match"]; present && !nestedMatchers(match) {
			return fmt.Errorf("unsupported nested matcher")
		}
		handlers, ok := route["handle"].([]any)
		if !ok || len(handlers) == 0 {
			return fmt.Errorf("route requires a handler array")
		}
		for _, entry := range handlers {
			handler, ok := entry.(map[string]any)
			if !ok {
				return fmt.Errorf("invalid handler object")
			}
			if err := v.handler(handler); err != nil {
				return err
			}
		}
	}
	return nil
}

func (v validation) handler(fields map[string]any) error {
	name, _ := fields["handler"].(string)
	validator, known := lookup(name)
	if !known || v.scope.HasHandler == nil || !v.scope.HasHandler(name) {
		return fmt.Errorf("handler requires a compiled module and semantic validator")
	}
	if (v.scope.Advanced || v.policy.AllowedHandlers != nil) && !slices.Contains(v.policy.AllowedHandlers, name) {
		return fmt.Errorf("handler is excluded by policy")
	}
	for _, denied := range v.policy.DeniedFields[name] {
		if _, present := fields[denied]; present {
			return fmt.Errorf("handler field is excluded by policy")
		}
	}
	if err := validator.Validate(fields, v.scope); err != nil {
		return err
	}
	if name == "reverse_proxy" {
		if err := v.policy.checkProxy(fields); err != nil {
			return err
		}
	}
	for _, field := range validator.NestedRoutes {
		if children, exists := fields[field]; exists {
			if err := v.routes(children, false); err != nil {
				return err
			}
		}
	}
	return nil
}

func exactHostMatcher(raw any, host string) bool {
	matches, ok := raw.([]any)
	if !ok || len(matches) != 1 {
		return false
	}
	item, ok := matches[0].(map[string]any)
	if !ok || len(item) != 1 {
		return false
	}
	hosts, ok := item["host"].([]any)
	return ok && len(hosts) == 1 && hosts[0] == host && host != "" && !strings.ContainsAny(host, "*{}")
}

func nestedMatchers(raw any) bool {
	sets, ok := raw.([]any)
	if !ok || len(sets) == 0 {
		return false
	}
	for _, entry := range sets {
		matchers, ok := entry.(map[string]any)
		if !ok || len(matchers) == 0 {
			return false
		}
		for name, raw := range matchers {
			values, ok := raw.([]any)
			if !ok || len(values) == 0 {
				return false
			}
			for _, value := range values {
				s, ok := value.(string)
				if !ok || !literal(s) ||
					(name == "path" && (!strings.HasPrefix(s, "/") || strings.ContainsAny(s, "*%"))) ||
					(name == "method" && !slices.Contains([]string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}, s)) ||
					(name != "path" && name != "method") {
					return false
				}
			}
		}
	}
	return true
}

func onlyFields(fields map[string]any, accepted ...string) bool {
	for name := range fields {
		if !slices.Contains(accepted, name) {
			return false
		}
	}
	return true
}

func literal(value string) bool {
	return !strings.ContainsAny(value, "{}\x00\r\n")
}
