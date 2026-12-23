package main

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/pem"
	"slices"
	"testing"
)

func testMasqueAccount(t *testing.T) masqueAccount {
	t.Helper()
	privDER, _, err := genECKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	_, peerDER, err := genECKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return masqueAccount{
		PrivateKey:    base64.StdEncoding.EncodeToString(privDER),
		PeerPublicKey: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: peerDER})),
		IPv4:          "172.16.0.2",
	}
}

func TestTunEndpoints(t *testing.T) {
	got, err := tunEndpoints("", false)
	if err != nil || !slices.Equal(got, []string{defaultTunEndpoint}) {
		t.Fatalf("empty spec = %v, %v; want the default endpoint", got, err)
	}
	got, err = tunEndpoints(" ", true)
	if err != nil || !slices.Equal(got, []string{"162.159.198.2:443", "162.159.199.2:443"}) {
		t.Fatalf("empty spec over HTTP/2 = %v, %v; want the .2 addresses", got, err)
	}
	got, err = tunEndpoints("162.159.198.1:443, 162.159.199.2:8443,[2606:4700:103::1]:443", false)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"162.159.198.1:443", "162.159.199.2:8443", "[2606:4700:103::1]:443"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for _, bad := range []string{"162.159.198.1", "example.com:443", "162.159.198.1:0", "162.159.198.1:70000"} {
		if _, err := tunEndpoints(bad, false); err == nil {
			t.Errorf("tunEndpoints(%q) accepted a bad endpoint", bad)
		}
	}
}

// The classic key exchange is the default: only the first preference gets a
// key share, and it must be P-256 so the QUIC ClientHello fits in one packet.
func TestMasqueClassicKexByDefault(t *testing.T) {
	if masquePQ {
		t.Fatal("masquePQ must default to false")
	}
	a := testMasqueAccount(t)
	cfg, err := a.tlsConfig()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.CurvePreferences) == 0 || cfg.CurvePreferences[0] != tls.CurveP256 {
		t.Fatalf("CurvePreferences = %v, want P-256 first", cfg.CurvePreferences)
	}
}

func TestMasquePoolsHoldBothBlocks(t *testing.T) {
	var got []string
	for _, p := range masquePoolsV4 {
		got = append(got, p.Addr().String())
	}
	for _, want := range []string{"162.159.198.1", "162.159.198.2", "162.159.199.1", "162.159.199.2"} {
		if !slices.Contains(got, want) {
			t.Errorf("masquePoolsV4 lacks %s", want)
		}
	}
	if masquePoolsV4[1].Addr().String() != "162.159.198.2" {
		t.Errorf("masquePoolsV4[1] = %s, want usque's default 162.159.198.2", masquePoolsV4[1].Addr())
	}
}
