/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package main

import (
	"context"
	"log/slog"
	"slices"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/cmdutil"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/mcp"

	"os"
)

// Usage: pawaanpu-mcp [stdio|http] [options].
func main() {
	run, mode := mcp.RunStdio, "stdio"
	if len(os.Args) > 1 && slices.Contains([]string{"stdio", "http"}, os.Args[1]) {
		if mode = os.Args[1]; mode == "http" {
			run = mcp.RunHTTP
		}
		os.Args = append(os.Args[:1], os.Args[2:]...)
	}
	cmdutil.Daemon("pawaanpu-mcp", "MCP server for the runtimes. Use `pawaanpu-mcp stdio` (default) or `pawaanpu-mcp http`",
		"/etc/mottainai-pawaanpu/mcp.yml", func(ctx context.Context, file string, log *slog.Logger) error {
			return run(ctx, file, log.With("mode", mode))
		})
}
