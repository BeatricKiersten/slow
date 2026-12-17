package main

import (
	"strings"
	"testing"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

func scAliasTestName(t *testing.T, s string) dns.Name {
	t.Helper()
	name, err := dns.ParseName(s)
	if err != nil {
		t.Fatal(err)
	}
	return name
}

func scAliasTestSetup(t *testing.T, xray, sshAlias, xrayAlias string) dns.Name {
	t.Helper()
	domain := scAliasTestName(t, "ns.contoh.net")
	scXrayDomainFlag, scXrayRouteFlag, scRoutesFileFlag = xray, "", ""
	if xray != "" {
		scXrayRouteFlag = "/vless=127.0.0.1:10002"
	}
	scHC = nil
	if err := scRouteSetup(domain); err != nil {
		t.Fatal(err)
	}
	scSSHAliasFlag, scXrayAliasFlag = sshAlias, xrayAlias
	t.Cleanup(func() {
		scSSHAliasFlag, scXrayAliasFlag, scAliases = "", "", nil
		scXrayDomainFlag, scXrayRouteFlag = "", ""
		_ = scRouteSetup(domain)
	})
	return domain
}

func scAliasRoute(name, domain dns.Name) int {
	return scQueryRoute(&dns.Message{Question: []dns.Question{{Name: name, Type: 16, Class: 1}}}, domain)
}

// Old NS names keep working: same route, prefix trimmed by the matching domain.
func TestSCAliasServesOldDomains(t *testing.T) {
	domain := scAliasTestSetup(t, "nsx.contoh.net", " old.contoh.net, Lama.Contoh.ORG ", "oldx.contoh.net")
	if err := scAliasSetup(domain); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		prefix int
		route  int
		ok     bool
	}{
		{"abc.def.ns.contoh.net", 2, scRouteSSH, true},
		{"abc.old.contoh.net", 1, scRouteSSH, true},
		{"abc.def.LAMA.contoh.org", 2, scRouteSSH, true},
		{"abc.nsx.contoh.net", 1, scRouteXray, true},
		{"a.b.c.oldx.contoh.net", 3, scRouteXray, true},
		{"abc.other.contoh.net", 0, scRouteSSH, false},
		{"contoh.net", 0, scRouteSSH, false},
	}
	for _, c := range cases {
		name := scAliasTestName(t, c.name)
		prefix, ok := scTrimTunnelDomain(name, domain)
		if ok != c.ok || len(prefix) != c.prefix {
			t.Fatalf("%s: prefix %d ok %v", c.name, len(prefix), ok)
		}
		if ok {
			if got := scAliasRoute(name, domain); got != c.route {
				t.Fatalf("%s: route %d, want %d", c.name, got, c.route)
			}
		}
	}
}

// The ON/OFF switches apply to aliases of each route.
func TestSCAliasFollowsRouteSwitch(t *testing.T) {
	domain := scAliasTestSetup(t, "nsx.contoh.net", "old.contoh.net", "oldx.contoh.net")
	if err := scAliasSetup(domain); err != nil {
		t.Fatal(err)
	}
	scRouteSSHOff.Store(true)
	defer scRouteSSHOff.Store(false)
	if got := scAliasRoute(scAliasTestName(t, "a.old.contoh.net"), domain); got != scRouteRefused {
		t.Fatalf("SSH alias with SSH OFF: %d", got)
	}
	if got := scAliasRoute(scAliasTestName(t, "a.oldx.contoh.net"), domain); got != scRouteXray {
		t.Fatalf("Xray alias with SSH OFF: %d", got)
	}
}

// The most specific domain wins, as with the Xray domain under the SSH domain.
func TestSCAliasLongestSuffixWins(t *testing.T) {
	domain := scAliasTestSetup(t, "x.ns.contoh.net", "", "y.x.ns.contoh.net")
	if err := scAliasSetup(domain); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]int{
		"a.ns.contoh.net":     scRouteSSH,
		"a.x.ns.contoh.net":   scRouteXray,
		"a.y.x.ns.contoh.net": scRouteXray,
	} {
		n := scAliasTestName(t, name)
		if got := scAliasRoute(n, domain); got != want {
			t.Fatalf("%s: route %d, want %d", name, got, want)
		}
	}
	prefix, ok := scTrimTunnelDomain(scAliasTestName(t, "a.b.y.x.ns.contoh.net"), domain)
	if !ok || len(prefix) != 2 {
		t.Fatalf("prefix %d ok %v", len(prefix), ok)
	}
}

// Without aliases the old matching code is used unchanged.
func TestSCAliasNoneKeepsOldMatching(t *testing.T) {
	domain := scAliasTestSetup(t, "nsx.contoh.net", "", "")
	if err := scAliasSetup(domain); err != nil {
		t.Fatal(err)
	}
	if len(scAliases) != 0 {
		t.Fatal("aliases from empty flags")
	}
	if _, ok := scTrimTunnelDomain(scAliasTestName(t, "a.old.contoh.net"), domain); ok {
		t.Fatal("unknown domain accepted")
	}
	if got := scAliasRoute(scAliasTestName(t, "a.nsx.contoh.net"), domain); got != scRouteXray {
		t.Fatalf("route %d", got)
	}
}

func TestSCAliasRejectsBadInput(t *testing.T) {
	for _, c := range []struct{ xray, ssh, xa, want string }{
		{"nsx.contoh.net", "ns.contoh.net", "", "sudah dipakai"},
		{"nsx.contoh.net", "NSX.contoh.net", "", "sudah dipakai"},
		{"nsx.contoh.net", "old.contoh.net", "OLD.contoh.net", "sudah dipakai"},
		{"", "", "oldx.contoh.net", "butuh -xray-domain"},
		{"", "a..b", "", "tidak valid"},
		{"", "a1.x,a2.x,a3.x,a4.x,a5.x,a6.x,a7.x,a8.x,a9.x", "", "maksimal"},
	} {
		domain := scAliasTestSetup(t, c.xray, c.ssh, c.xa)
		err := scAliasSetup(domain)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%+v: err %v", c, err)
		}
	}
}

func TestSCAliasRejectsHCOverlap(t *testing.T) {
	domain := scAliasTestSetup(t, "", "old.hc.contoh.net", "")
	scHC = &scHCRelay{domain: scAliasTestName(t, "hc.contoh.net")}
	defer func() { scHC = nil }()
	if err := scAliasSetup(domain); err == nil || !strings.Contains(err.Error(), "HC") {
		t.Fatalf("err %v", err)
	}
}
