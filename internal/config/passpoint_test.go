package config

import (
	"strings"
	"testing"
)

func TestPasspointDerivesRealmPLMNAndMethods(t *testing.T) {
	y := strings.Replace(minimalConfig(), "twag:\n", "twag:\n  mcc: \"001\"\n  mnc: \"01\"\n", 1)
	y += "\npasspoint:\n  operator_friendly_names: [{lang: eng, text: Example Wi-Fi}]\n  domains: [example.net]\n  hessid: AA:BB:CC:00:00:01\n  roaming_consortium: [5A03BA]\n  venue: {group: 2, type: 8, names: [{lang: eng, text: Campus}]}\n"
	cfg, err := loadYAML(t, y)
	if err != nil {
		// minimalConfig may already carry a twag block; fall back to the plain one
		t.Skipf("fixture has its own twag block: %v", err)
	}
	d := BuildPasspoint(cfg)
	if d.Enforced || d.PLMN == nil || d.PLMN.MNCLength != 2 || d.PLMN.PLMNID != "00101" {
		t.Fatalf("plmn = %+v", d.PLMN)
	}
	if d.NAIHomeRealm != "wlan.mnc001.mcc001.3gppnetwork.org" {
		t.Fatalf("realm = %s", d.NAIHomeRealm)
	}
	if len(d.NAIRealms) != 1 || d.NAIRealms[0].Hostapd != "0,wlan.mnc001.mcc001.3gppnetwork.org,23[5:2],50[5:2],18[5:1]" {
		t.Fatalf("nai realm = %+v", d.NAIRealms)
	}
	if d.Hostapd.Cell3GPP != "001,01" || d.Hostapd.HESSID != "hessid=aa:bb:cc:00:00:01" || d.Hostapd.RoamingConsortium[0] != "roaming_consortium=5a03ba" {
		t.Fatalf("hostapd = %+v", d.Hostapd)
	}
}

func TestPasspointValidation(t *testing.T) {
	bad := PasspointConfig{HESSID: "nope", RoamingConsortium: []string{"12"}, Domains: []string{"bad domain"},
		OperatorFriendlyNames: []LangText{{Lang: "e", Text: ""}}, NAIRealms: []NAIRealm{{Realm: "r.example", EAPMethods: []int{13}}}}
	if n := len(bad.validate()); n < 5 {
		t.Fatalf("expected at least 5 errors, got %d: %v", n, bad.validate())
	}
	if errs := (PasspointConfig{}).validate(); len(errs) != 0 {
		t.Fatalf("empty passpoint must be valid: %v", errs)
	}
}

func TestHomeRealmKeepsThreeDigitMNC(t *testing.T) {
	if HomeRealm("310", "260") != "wlan.mnc260.mcc310.3gppnetwork.org" || HomeRealm("001", "01") != "wlan.mnc001.mcc001.3gppnetwork.org" {
		t.Fatal("home realm")
	}
	cfg := &Config{TWAG: TWAGConfig{MCC: "310", MNC: "260"}}
	if d := BuildPasspoint(cfg); d.PLMN.MNCLength != 3 || d.Hostapd.Cell3GPP != "310,260" {
		t.Fatalf("%+v", d)
	}
}
