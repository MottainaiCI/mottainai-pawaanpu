/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package main

import (
	"github.com/MottainaiCI/mottainai-pawaanpu/integrations/pawaanpu-events"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/cmdutil"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/eventsd"
)

func main() {
	cmdutil.Daemon("pawaanpu-events", "forward the events to external systems", "/etc/mottainai-pawaanpu/events.yml",
		eventsd.Run(brokers.Builders()))
}
