package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"strings"

	"www.bamsoftware.com/git/dnstt.git/dns"
)

// Domain NS lama tetap dilayani (sc-fast29).
//
// Config SlowDNS pembeli menyimpan domain NS. Saat pemilik mengganti NS, config
// lama mati walau kunci server sama. -domain-alias dan -xray-domain-alias
// mendaftarkan domain lain yang dilayani persis seperti domain SSH / Xray:
// kunci, jalur, saklar ON/OFF, dan sesi sama. Jawaban DNS memakai nama dari
// query, jadi klien tidak tahu domain mana yang "utama". Tanpa alias, semua
// jalur kode tetap seperti sc-fast28 (pencocokan lama dipakai apa adanya).
//
// Domain yang paling panjang (paling spesifik) menang kalau beberapa cocok,
// sama seperti aturan domain Xray di bawah domain SSH.
const scAliasMax = 8

type scAlias struct {
	name  dns.Name
	route int
}

var (
	scSSHAliasFlag  string
	scXrayAliasFlag string

	// Diisi sekali oleh scAliasSetup sebelum goroutine mulai; setelah itu hanya dibaca.
	scAliases []scAlias
)

func scAliasFlags() {
	flag.StringVar(&scSSHAliasFlag, "domain-alias", "", "old tunnel domains still served like the SSH domain, comma-separated")
	flag.StringVar(&scXrayAliasFlag, "xray-domain-alias", "", "old tunnel domains still served like -xray-domain, comma-separated")
}

func scParseAliasList(raw string, route int, taken []dns.Name) ([]scAlias, []dns.Name, error) {
	var out []scAlias
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		name, err := dns.ParseName(item)
		if err != nil || len(name) == 0 {
			return nil, nil, fmt.Errorf("domain alias tidak valid %+q: %v", item, err)
		}
		for _, other := range taken {
			if scNameEqualFold(name, other) {
				return nil, nil, fmt.Errorf("domain alias %s sudah dipakai domain lain", name)
			}
		}
		if scHC != nil && scHCOverlaps(name, scHC.domain) {
			return nil, nil, fmt.Errorf("domain alias %s bertumpang tindih dengan domain HC", name)
		}
		out = append(out, scAlias{name: name, route: route})
		taken = append(taken, name)
	}
	if len(out) > scAliasMax {
		return nil, nil, fmt.Errorf("domain alias maksimal %d per jalur", scAliasMax)
	}
	return out, taken, nil
}

// scAliasSetup dipanggil sekali setelah scRouteSetup dan scHCSetup.
func scAliasSetup(domain dns.Name) error {
	scAliases = nil
	taken := []dns.Name{domain}
	if len(scXrayDomain) != 0 {
		taken = append(taken, scXrayDomain)
	}
	ssh, taken, err := scParseAliasList(scSSHAliasFlag, scRouteSSH, taken)
	if err != nil {
		return err
	}
	xray, _, err := scParseAliasList(scXrayAliasFlag, scRouteXray, taken)
	if err != nil {
		return err
	}
	if len(xray) != 0 && len(scXrayDomain) == 0 {
		return errors.New("-xray-domain-alias butuh -xray-domain")
	}
	scAliases = append(ssh, xray...)
	if len(scAliases) != 0 {
		log.Printf("ns alias: %d SSH, %d Xray", len(ssh), len(xray))
	}
	return nil
}

// scAliasMatch: jalur dan panjang (label) domain terpanjang yang menjadi akhiran
// name; n 0 = bukan domain kita. Hanya dipakai kalau ada alias.
func scAliasMatch(name, domain dns.Name) (route int, n int) {
	route = scRouteSSH
	if scNameHasSuffix(name, domain) {
		n = len(domain)
	}
	if len(scXrayDomain) > n && scNameHasSuffix(name, scXrayDomain) {
		route, n = scRouteXray, len(scXrayDomain)
	}
	for i := range scAliases {
		a := &scAliases[i]
		if len(a.name) > n && scNameHasSuffix(name, a.name) {
			route, n = a.route, len(a.name)
		}
	}
	return route, n
}

// scNameIsXray menggantikan scXrayWins di scQueryRoute.
func scNameIsXray(name, domain dns.Name) bool {
	if len(scAliases) == 0 {
		return scXrayWins(name, domain)
	}
	route, n := scAliasMatch(name, domain)
	return n > 0 && route == scRouteXray
}
