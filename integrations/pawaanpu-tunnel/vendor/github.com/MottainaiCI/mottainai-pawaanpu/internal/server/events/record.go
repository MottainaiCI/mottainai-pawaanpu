/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package events

import "github.com/MottainaiCI/mottainai-pawaanpu/internal/logs"

// logRecord is a record with the offset of the next one.
type logRecord struct {
	*logs.Record
	next uint64
}

func newRecord(r *logs.Record) *logRecord { return &logRecord{Record: r, next: r.Next()} }
