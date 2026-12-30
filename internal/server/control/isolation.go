/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package control

import (
	"context"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/core"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/errs"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/permission"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/profiles"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/security"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/server/auth"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type isolationService struct {
	controlpb.UnimplementedIsolationServiceServer
	core *core.Runtime
}

// manager returns true for the clients that see all the profiles.
func manager(id *security.Identity) bool {
	if id.Namespace != "" {
		return false
	}
	p := id.Permissions
	return id.Admin || p.Has(permission.IsolationWrite) || p.Has(permission.IsolationRootfs) || p.Has(permission.IsolationDrain)
}

// author returns the name of a client that can modify the profiles, that are
// common to all the listeners.
func author(ctx context.Context) (string, error) {
	id := auth.From(ctx).Identity
	if id.Namespace != "" {
		return "", status.Error(codes.PermissionDenied, "the isolation profiles can't be modified from a listener with a namespace")
	}
	return id.Name, nil
}

func (s *isolationService) get(ctx context.Context, name string) (*controlpb.Profile, error) {
	id := auth.From(ctx).Identity
	m := manager(id)
	if !m && !id.Selectable(name) {
		return nil, errs.NotFound("isolation profile", name)
	}
	return s.core.Profiles.Info(name, m)
}

func (s *isolationService) ListProfiles(ctx context.Context, _ *controlpb.ListProfilesRequest) (*controlpb.ListProfilesResponse, error) {
	ans := &controlpb.ListProfilesResponse{}
	for _, n := range s.core.Profiles.Names() {
		if p, err := s.get(ctx, n); err == nil {
			ans.Profiles = append(ans.Profiles, p)
		}
	}
	return ans, nil
}

func (s *isolationService) GetProfile(ctx context.Context, req *controlpb.GetProfileRequest) (*controlpb.GetProfileResponse, error) {
	p, err := s.get(ctx, req.Name)
	if err != nil {
		return nil, err
	}
	return &controlpb.GetProfileResponse{Profile: p}, nil
}

func (s *isolationService) apply(ctx context.Context, op profiles.Operation) (*controlpb.Profile, error) {
	a, err := author(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.core.Profiles.Apply(a, op); err != nil {
		return nil, errs.FromOS(err)
	}
	return s.get(ctx, op.Name)
}

func (s *isolationService) CreateProfile(ctx context.Context, req *controlpb.CreateProfileRequest) (*controlpb.CreateProfileResponse, error) {
	p, err := s.apply(ctx, profiles.CreateOperation(req))
	if err != nil {
		return nil, err
	}
	return &controlpb.CreateProfileResponse{Profile: p}, nil
}

func (s *isolationService) UpdateProfile(ctx context.Context, req *controlpb.UpdateProfileRequest) (*controlpb.UpdateProfileResponse, error) {
	p, err := s.apply(ctx, profiles.UpdateOperation(req))
	if err != nil {
		return nil, err
	}
	return &controlpb.UpdateProfileResponse{Profile: p}, nil
}

func (s *isolationService) PrepareRootfs(ctx context.Context, req *controlpb.PrepareRootfsRequest) (*controlpb.PrepareTransferResponse, error) {
	a, err := author(ctx)
	if err != nil {
		return nil, err
	}
	var op profiles.Operation
	switch o := req.Operation.(type) {
	case *controlpb.PrepareRootfsRequest_Create:
		op = profiles.CreateOperation(o.Create)
	case *controlpb.PrepareRootfsRequest_Update:
		op = profiles.UpdateOperation(o.Update)
	default:
		return nil, errs.Invalid("operation not defined")
	}
	i, err := s.core.Profiles.Prepare(a, op)
	if err != nil {
		return nil, errs.FromOS(err)
	}
	c := auth.From(ctx)
	return s.core.Transfers.PrepareRootfs(c.Identity, c.Session.ID, i, req.Compression, req.ExpectedSha256)
}

func (s *isolationService) RollbackRootfs(ctx context.Context, req *controlpb.RollbackRootfsRequest) (*controlpb.RollbackRootfsResponse, error) {
	a, err := author(ctx)
	if err == nil {
		err = s.core.Profiles.Rollback(a, req.Name, req.Revision, req.Clean)
	}
	if err != nil {
		return nil, err
	}
	p, err := s.get(ctx, req.Name)
	return &controlpb.RollbackRootfsResponse{Profile: p}, err
}

func (s *isolationService) RemoveProfile(ctx context.Context, req *controlpb.RemoveProfileRequest) (*controlpb.RemoveProfileResponse, error) {
	a, err := author(ctx)
	if err != nil {
		return nil, err
	}
	removed, err := s.core.Profiles.Remove(a, req.Name, req.Clean)
	if err != nil {
		return nil, err
	}
	return &controlpb.RemoveProfileResponse{Removed: removed}, nil
}

func (s *isolationService) DrainProfile(ctx context.Context, req *controlpb.DrainProfileRequest) (*controlpb.DrainProfileResponse, error) {
	a, err := author(ctx)
	if err == nil {
		err = s.core.Profiles.Drain(a, req.Name, req.Clean)
	}
	if err != nil {
		return nil, err
	}
	p, err := s.get(ctx, req.Name)
	return &controlpb.DrainProfileResponse{Profile: p}, err
}

func (s *isolationService) UndrainProfile(ctx context.Context, req *controlpb.UndrainProfileRequest) (*controlpb.UndrainProfileResponse, error) {
	a, err := author(ctx)
	if err == nil {
		err = s.core.Profiles.Undrain(a, req.Name)
	}
	if err != nil {
		return nil, err
	}
	p, err := s.get(ctx, req.Name)
	return &controlpb.UndrainProfileResponse{Profile: p}, err
}

func (s *isolationService) ReloadProfiles(ctx context.Context, _ *controlpb.ReloadProfilesRequest) (*controlpb.ReloadProfilesResponse, error) {
	a, err := author(ctx)
	if err != nil {
		return nil, err
	}
	return s.core.Profiles.Reload(a)
}
