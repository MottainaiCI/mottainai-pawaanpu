/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package main

import (
	"crypto/ecdsa"
	"crypto/tls"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
)

func TestProvision(t *testing.T) {
	source, target := t.TempDir(), filepath.Join(t.TempDir(), "tls")
	if ok, err := provision(source, target); ok || err != nil {
		t.Fatalf("unexpected result %v %v", ok, err)
	}
	write := func() []byte {
		ca, err := pki.NewCA("test", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		cert, key, err := ca.Issue("vm", []string{"vm"}, true, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		pem, _, _ := ca.PEM()
		for n, d := range map[string][]byte{"server.crt": cert, "server.key": key, "ca.crt": pem} {
			_ = os.MkdirAll(filepath.Join(source, n), 0755)
			if err := os.WriteFile(filepath.Join(source, n, "raw"), d, 0600); err != nil {
				t.Fatal(err)
			}
		}
		return cert
	}
	// The second one replaces the previous certificates.
	for range 2 {
		cert := write()
		if ok, err := provision(source, target); !ok || err != nil {
			t.Fatalf("unexpected result %v %v", ok, err)
		}
		if d, _ := os.ReadFile(filepath.Join(target, "server.crt")); string(d) != string(cert) {
			t.Error("certificate not installed")
		}
		if i, err := os.Stat(filepath.Join(target, "server.key")); err != nil || i.Mode() != 0600 {
			t.Errorf("unexpected mode of the key %v %v", i, err)
		}
	}
	// A renewal survives a restart of the service.
	cert := write()
	key, _ := os.ReadFile(filepath.Join(source, "server.key", "raw"))
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := pki.NewCA("test", 3*time.Hour)
	der, err := ca.Sign(pair.PrivateKey.(*ecdsa.PrivateKey).Public(), "vm", []string{"vm"}, true, 2*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	renewed := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(filepath.Join(target, "server.crt"), renewed, 0600); err != nil {
		t.Fatal(err)
	}
	if ok, err := provision(source, target); !ok || err != nil {
		t.Fatalf("unexpected result %v %v", ok, err)
	}
	if d, _ := os.ReadFile(filepath.Join(target, "server.crt")); string(d) != string(renewed) {
		t.Error("the certificate renewed was replaced")
	}
	// An incomplete set doesn't touch the installed files.
	os.RemoveAll(filepath.Join(source, "server.key"))
	if _, err := provision(source, target); err == nil {
		t.Error("incomplete files accepted")
	}
}
