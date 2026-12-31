/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/security"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/pki"
)

// fwCfgDir contains the files supplied by the host with the option fw_cfg of
// QEMU. They are readable only by root.
const fwCfgDir = "/sys/firmware/qemu_fw_cfg/by_name/opt/org.mottainai.pawaanpu"

// provision installs the certificates of the runtime. It returns false if the
// host doesn't supply them.
func provision(source, target string) (bool, error) {
	files := map[string][]byte{}
	for _, n := range []string{"server.crt", "server.key", "ca.crt"} {
		data, err := os.ReadFile(filepath.Join(source, n, "raw"))
		if errors.Is(err, fs.ErrNotExist) && len(files) == 0 && n == "server.crt" {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		files[n] = data
	}
	if _, err := tls.X509KeyPair(files["server.crt"], files["server.key"]); err != nil {
		return false, fmt.Errorf("invalid certificate of the server: %w", err)
	}
	// The host could have renewed it after the boot: that of the boot, installed again
	// with a restart of the service, ends before.
	if l, err := pki.LoadCertificates(filepath.Join(target, "server.crt")); err == nil {
		b, _ := pem.Decode(files["server.crt"])
		if c, err := x509.ParseCertificate(b.Bytes); err == nil && security.SameServer(l[0], c) && l[0].NotAfter.After(c.NotAfter) {
			delete(files, "server.crt")
		}
	}
	if err := os.MkdirAll(target, 0700); err != nil {
		return false, err
	}
	for n, data := range files {
		tmp := filepath.Join(target, "."+n+".tmp")
		if err := os.Remove(tmp); err != nil && !os.IsNotExist(err) {
			return false, err
		}
		if err := os.WriteFile(tmp, data, 0600); err != nil {
			return false, err
		}
		if err := os.Rename(tmp, filepath.Join(target, n)); err != nil {
			return false, err
		}
	}
	_, err := pki.LoadPool(filepath.Join(target, "ca.crt"))
	return err == nil, err
}

func newProvisionCommand() *cobra.Command {
	var source, target string
	cmd := &cobra.Command{
		Use:   "provision",
		Short: "Install the certificates supplied by the host of the virtual machine",
		Long: `Install the certificates supplied by the host of the virtual machine through
the fw_cfg device of QEMU, before the start of the daemon.

It's used by the disposable virtual machines, i.e. those of mottainai-agent,
that have a new certificate at every boot. Without the files of the host nothing
is changed.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ok, err := provision(source, target)
			if err == nil && ok {
				fmt.Fprintln(cmd.OutOrStdout(), "certificates installed on", target)
			} else if err == nil {
				fmt.Fprintln(cmd.OutOrStdout(), "no certificates supplied by the host")
			}
			return err
		},
	}
	cmd.Flags().StringVar(&source, "source", fwCfgDir, "directory with the files of the host")
	cmd.Flags().StringVar(&target, "tls-dir", "/etc/mottainai-pawaanpu/tls", "directory of the certificates")
	return cmd
}
