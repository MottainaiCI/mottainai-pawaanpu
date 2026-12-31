/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package main

import (
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/cmdutil"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/hostd"
)

func main() {
	cmdutil.Daemon("pawaanpu-hostd", "access to the runtimes of the guests of a host", "/etc/mottainai-pawaanpu/hostd.yml", hostd.Run,
		cmdutil.Command{Use: "prepare", Short: "Download and prepare the images of the flavors, then exit", Run: hostd.Prepare})
}
