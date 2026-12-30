/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Build of a local directory on a runtime with the Go SDK:
//
//	go run ./integrations/examples/go tcp:build1.example.org ./sources ./dist -- make
//
// The certificates are read from PAWAANPU_CERT, PAWAANPU_KEY and PAWAANPU_CA.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"time"

	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
)

func build(ctx context.Context, endpoint, sources, artifacts string, command []string) (code int32, err error) {
	e, useTLS, err := pawaanpu.ParseEndpoint(endpoint, os.Getenv("PAWAANPU_PORTS"))
	if err != nil {
		return 0, err
	}
	o := pawaanpu.Options{ClientName: "example"}
	if useTLS {
		if o.TLS, err = pawaanpu.ClientTLS(os.Getenv("PAWAANPU_CERT"), os.Getenv("PAWAANPU_KEY"), os.Getenv("PAWAANPU_CA"),
			os.Getenv("PAWAANPU_SERVER_NAME")); err != nil {
			return 0, err
		}
	}
	c, err := pawaanpu.Dial(ctx, e, o)
	if err != nil {
		return 0, err
	}
	defer c.Close()

	ws, err := c.Workspaces.Create(ctx, pawaanpu.WorkspaceOptions{Name: "example"})
	if err != nil {
		return 0, err
	}
	defer func() { // Also if the build is interrupted.
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		err = errors.Join(err, c.Workspaces.Destroy(cctx, ws.ID, true))
	}()
	if err := c.Archives.Upload(ctx, ws.ID, sources, "."); err != nil {
		return 0, err
	}
	o2 := pawaanpu.ExecutionOptions{WorkspaceID: ws.ID, Command: command, Timeout: time.Hour}
	// A temporary credential, never written on the command line.
	if t := os.Getenv("BUILD_TOKEN"); t != "" {
		s, err := c.Secrets.Inject(ctx, "build-token", []byte(t), time.Hour)
		if err != nil {
			return 0, err
		}
		defer c.Secrets.Revoke(context.WithoutCancel(ctx), s.ID)
		o2.SecretEnv = map[string]string{"BUILD_TOKEN": s.ID}
	}
	x, err := c.Execution.Start(ctx, o2)
	if err != nil {
		return 0, err
	}
	end, err := c.Logs.Copy(ctx, x.ID, os.Stdout, os.Stderr, nil)
	if err != nil || end.ExitCode != 0 {
		return end.GetExitCode(), err
	}
	return 0, c.Archives.Fetch(ctx, ws.ID, ".", artifacts)
}

func main() {
	if len(os.Args) < 6 || os.Args[4] != "--" {
		fmt.Fprintln(os.Stderr, "usage: example <endpoint> <sources> <artifacts> -- <command>...")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	code, err := build(ctx, os.Args[1], os.Args[2], os.Args[3], os.Args[5:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	os.Exit(int(code))
}
