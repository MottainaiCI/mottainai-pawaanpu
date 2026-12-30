/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package main

import (
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/cmdutil"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/relay"
)

func main() {
	cmdutil.Daemon("pawaanpu-relay", "relay of the runtimes without incoming connections", "/etc/mottainai-pawaanpu/relay.yml", relay.Run)
}
