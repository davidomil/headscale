package v2

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestProtectedSources(t *testing.T) {
	pools := []netip.Prefix{
		netip.MustParsePrefix("100.100.50.0/23"),
		netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
	}
	protected := []netip.Addr{
		netip.MustParseAddr("100.100.50.2"),
		netip.MustParseAddr("fd7a:115c:a1e0::2"),
	}
	grant := func(source string) string {
		return fmt.Sprintf(`{"grants":[{"src":[%q],"dst":["192.0.2.0/24"],"ip":["*"]}]}`, source)
	}
	acl := func(source string) string {
		return fmt.Sprintf(`{"acls":[{"action":"accept","src":[%q],"dst":["192.0.2.25:8123"]}]}`, source)
	}

	tests := []struct {
		name string
		raw  string
		deny bool
	}{
		{name: "registered IPv4 host prefix", raw: grant("100.100.50.2/32")},
		{name: "registered bare IPv4", raw: grant("100.100.50.2")},
		{name: "registered IPv6", raw: grant("fd7a:115c:a1e0::2/128")},
		{name: "registered host alias", raw: `{"hosts":{"device":"100.100.50.2"},"grants":[{"src":["device"],"dst":["192.0.2.0/24"],"ip":["*"]}]}`},
		{name: "HuJSON and whitespace", raw: "{\n // The protected example device retains subnet access.\n \"grants\": [{\"src\": [\"100.100.50.2/32\",], \"dst\": [\"192.0.2.0/24\"], \"ip\": [\"*\"],},],\n}"},
		{name: "example service subnet and exit shape", raw: `{
			"groups":{"group:services":["alice@","bob@"],"group:admins":["alice@"],"group:exit-router":["alice@","bob@"]},
			"tagOwners":{"tag:service-gateway":["group:admins"],"tag:exit-router":["group:admins"]},
			"grants":[
				{"src":["group:services"],"dst":["tag:service-gateway"],"ip":["tcp:443","tcp:22"]},
				{"src":["100.100.50.2/32"],"dst":["192.0.2.0/24"],"via":["tag:service-gateway"],"ip":["*"]},
				{"src":["group:exit-router"],"dst":["autogroup:internet"],"via":["tag:exit-router"],"ip":["*"]}
			]}`},
		{name: "registered ACL source", raw: acl("100.100.50.2")},
		{name: "unregistered ACL source", raw: acl("100.100.50.9"), deny: true},
		{name: "unregistered literal", raw: grant("100.100.50.9/32"), deny: true},
		{name: "unregistered IPv6", raw: grant("fd7a:115c:a1e0::9"), deny: true},
		{name: "overlay pool range", raw: grant("100.100.50.0/23"), deny: true},
		{name: "overlapping supernet", raw: grant("100.64.0.0/10"), deny: true},
		{name: "IPv6 range", raw: grant("fd7a:115c:a1e0::/64"), deny: true},
		{name: "unregistered host alias", raw: `{"hosts":{"other":"100.100.50.9"},"grants":[{"src":["other"],"dst":["192.0.2.0/24"],"ip":["*"]}]}`, deny: true},
		{name: "broad host alias", raw: `{"hosts":{"all-mesh":"100.100.50.0/23"},"grants":[{"src":["all-mesh"],"dst":["192.0.2.0/24"],"ip":["*"]}]}`, deny: true},
		{name: "wildcard", raw: grant("*"), deny: true},
		{name: "danger all", raw: grant("autogroup:danger-all"), deny: true},
		{name: "static outside configured pool", raw: grant("100.100.48.2")},
		{name: "non-overlay subnet", raw: grant("192.0.2.0/24")},
		{name: "username", raw: grant("alice@")},
		{name: "group", raw: `{"groups":{"group:services":["alice@","bob@"]},"grants":[{"src":["group:services"],"dst":["192.0.2.0/24"],"ip":["*"]}]}`},
		{name: "tag", raw: `{"tagOwners":{"tag:device":["alice@"]},"grants":[{"src":["tag:device"],"dst":["192.0.2.0/24"],"ip":["*"]}]}`},
		{name: "members", raw: grant("autogroup:member")},
		{name: "tagged devices", raw: grant("autogroup:tagged")},
		{name: "app-only wildcard", raw: `{"grants":[{"src":["*"],"dst":["*"],"app":{"example.com/cap/read":[{}]}}]}`},
		{name: "mixed app and IP wildcard", raw: `{"grants":[{"src":["*"],"dst":["*"],"ip":["tcp:443"],"app":{"example.com/cap/read":[{}]}}]}`, deny: true},
		{name: "mixed protected and unregistered", raw: `{"grants":[{"src":["100.100.50.2","100.100.50.9"],"dst":["192.0.2.0/24"],"ip":["*"]}]}`, deny: true},
		{name: "ACL checked alongside grants", raw: `{"grants":[],"acls":[{"action":"accept","src":["100.100.50.9"],"dst":["192.0.2.25:8123"]}]}`, deny: true},
		{name: "explicit deny all grants", raw: `{"grants":[]}`},
		{name: "explicit deny all ACLs", raw: `{"acls":[]}`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := unmarshalPolicy([]byte(tt.raw)); err != nil {
				t.Fatalf("test policy must pass upstream parsing: %v", err)
			}
			err := ValidateProtectedSources([]byte(tt.raw), pools, protected)
			if (err != nil) != tt.deny {
				t.Fatalf("deny = %v, error = %v", tt.deny, err)
			}
			if tt.deny && !strings.Contains(err.Error(), "protected") {
				t.Fatalf("denial does not identify missing protection: %v", err)
			}
		})
	}
}

func TestProtectedSourcesRejectsImplicitAllowAll(t *testing.T) {
	pools := []netip.Prefix{netip.MustParsePrefix("100.100.50.0/23")}
	for _, raw := range []string{"", " ", "{}", "null", `{"grants":null,"acls":null}`, `{"groups":{"group:services":["alice@"]}}`} {
		t.Run(fmt.Sprintf("policy=%q", raw), func(t *testing.T) {
			if err := ValidateProtectedSources([]byte(raw), pools, nil); err == nil {
				t.Fatal("implicit allow-all policy accepted")
			}
		})
	}
}

func TestProtectedSourcesRejectsInvalidInputs(t *testing.T) {
	for _, pools := range [][]netip.Prefix{nil, {{}}} {
		if err := ValidateProtectedSources([]byte(`{"grants":[]}`), pools, nil); err == nil {
			t.Fatal("missing or invalid overlay pool accepted")
		}
	}
	if err := ValidateProtectedSources([]byte(`{"grants":[`), []netip.Prefix{netip.MustParsePrefix("100.100.50.0/23")}, nil); err == nil {
		t.Fatal("malformed policy accepted")
	}
}

func TestProtectedSourcesReleasedRegistry(t *testing.T) {
	pools := []netip.Prefix{netip.MustParsePrefix("100.100.50.0/23")}
	static := []byte(`{"grants":[{"src":["100.100.50.2"],"dst":["192.0.2.0/24"],"ip":["*"]}]}`)
	if err := ValidateProtectedSources(static, pools, nil); err == nil {
		t.Fatal("released registry still permits a static overlay source")
	}
	for _, raw := range []string{
		`{"grants":[]}`,
		`{"grants":[{"src":["alice@"],"dst":["192.0.2.0/24"],"ip":["*"]}]}`,
	} {
		if err := ValidateProtectedSources([]byte(raw), pools, nil); err != nil {
			t.Fatalf("released registry blocks deny-all or identity policy: %v", err)
		}
	}
}

func TestProtectedSourcesNeverExpandsRegisteredHostsIntoRanges(t *testing.T) {
	pools := []netip.Prefix{netip.MustParsePrefix("100.100.50.0/23")}
	protected := []netip.Addr{netip.MustParseAddr("100.100.50.2"), netip.MustParseAddr("100.100.50.3")}
	raw := []byte(`{"grants":[{"src":["100.100.50.2/31"],"dst":["192.0.2.0/24"],"ip":["*"]}]}`)
	if err := ValidateProtectedSources(raw, pools, protected); err == nil {
		t.Fatal("broad static range accepted because all current addresses are registered")
	}
}
