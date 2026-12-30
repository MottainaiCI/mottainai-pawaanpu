/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package audit writes who did what: a JSON object for every line. The log
// contains the identifiers of the resources, never commands, variables,
// paths or secrets.
package audit

import (
	"encoding/json"
	"maps"
	"strings"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/logfile"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Record is an operation.
type Record struct {
	Time      time.Time         `json:"time"`
	Client    string            `json:"client"`
	Admin     bool              `json:"admin,omitempty"`
	Transport string            `json:"transport"`
	Listener  string            `json:"listener"`
	Peer      string            `json:"peer,omitempty"`
	Session   string            `json:"session,omitempty"`
	Method    string            `json:"method"`
	Code      string            `json:"code"`
	Error     string            `json:"error,omitempty"`
	Resources map[string]string `json:"resources,omitempty"`
}

// Log is the file of the operations. A nil value ignores the records.
type Log struct {
	file *logfile.File
}

// Open opens the file, that can be rotated: see logfile.
func Open(path string) (*Log, error) {
	f, err := logfile.Open(path, 0600)
	if err != nil {
		return nil, err
	}
	return &Log{file: f}, nil
}

func (l *Log) Write(r *Record) error {
	if l == nil {
		return nil
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = l.file.Write(append(data, '\n'))
	return err
}

func (l *Log) Close() {
	if l != nil {
		l.file.Close()
	}
}

// Resources returns the identifiers contained by the messages: the fields
// <resource>_id and the id of the resources returned.
func Resources(messages ...interface{}) map[string]string {
	ans := map[string]string{}
	for _, i := range messages {
		if ids, ok := i.(map[string]string); ok { // Already extracted.
			maps.Copy(ans, ids)
			continue
		}
		m, ok := i.(proto.Message)
		if !ok || m == nil || !m.ProtoReflect().IsValid() {
			continue
		}
		if p := profile(m); p != "" {
			ans["isolation"] = p[:min(len(p), 64)]
		}
		m.ProtoReflect().Range(func(f protoreflect.FieldDescriptor, v protoreflect.Value) bool {
			name := string(f.Name())
			switch {
			case f.IsList() || f.IsMap():
			case f.Kind() == protoreflect.StringKind && strings.HasSuffix(name, "_id"):
				id := v.String()
				if len(id) > 64 {
					id = id[:64] // Chosen by the client.
				}
				ans[strings.TrimSuffix(name, "_id")] = id
			case f.Kind() == protoreflect.MessageKind:
				if id := f.Message().Fields().ByName("id"); id != nil && id.Kind() == protoreflect.StringKind {
					ans[name] = v.Message().Get(id).String()
				}
				// The mapping between the client, the workspace and its network.
				if w, ok := v.Message().Interface().(*controlpb.Workspace); ok && w.Isolation != nil {
					ans["isolation"], ans["network"] = w.Isolation.Profile, w.Isolation.Network
				}
			}
			return true
		})
	}
	return ans
}

// profile returns the isolation profile of the requests that manage it.
func profile(m proto.Message) string {
	switch r := m.(type) {
	case *controlpb.CreateProfileRequest:
		return r.Name
	case *controlpb.UpdateProfileRequest:
		return r.Name
	case *controlpb.RemoveProfileRequest:
		return r.Name
	case *controlpb.DrainProfileRequest:
		return r.Name
	case *controlpb.UndrainProfileRequest:
		return r.Name
	case *controlpb.RollbackRootfsRequest:
		return r.Name
	case *controlpb.PrepareRootfsRequest:
		if c := r.GetCreate(); c != nil {
			return c.Name
		}
		return r.GetUpdate().GetName()
	}
	return ""
}
