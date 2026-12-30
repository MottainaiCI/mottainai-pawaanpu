/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package server

import (
	"testing"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/permission"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/security"

	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
)

// Every method of the API must have a permission, and every permission must
// be used.
func TestEveryMethodHasAPermission(t *testing.T) {
	// Verified by permittedRootfs.
	methods, used := map[string]bool{}, map[permission.Permission]bool{permission.IsolationRootfs: true}
	protoregistry.GlobalFiles.RangeFiles(func(f protoreflect.FileDescriptor) bool {
		if f.Package().Parent() != "mottainai.pawaanpu.v1" {
			return true
		}
		for i := 0; i < f.Services().Len(); i++ {
			s := f.Services().Get(i)
			for n := 0; n < s.Methods().Len(); n++ {
				m := "/" + string(s.FullName()) + "/" + string(s.Methods().Get(n).Name())
				methods[m] = true
				p, ok := permissions[m]
				if !ok {
					t.Errorf("%s without a permission", m)
				}
				used[p] = true
			}
		}
		return true
	})
	if len(methods) != len(permissions) {
		t.Errorf("%d methods and %d permissions", len(methods), len(permissions))
	}
	for _, p := range permission.All {
		if !used[p] {
			t.Errorf("permission %s not used", p)
		}
	}
	if permitted(&security.Identity{Permissions: permission.Full()}, "/unknown/Method") == nil {
		t.Error("unknown method permitted")
	}
}
