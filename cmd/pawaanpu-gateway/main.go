/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package main

import (
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/cmdutil"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/gateway"
)

func main() {
	cmdutil.Daemon("pawaanpu-gateway", "REST API for the runtimes", "/etc/mottainai-pawaanpu/gateway.yml", gateway.Run)
}
