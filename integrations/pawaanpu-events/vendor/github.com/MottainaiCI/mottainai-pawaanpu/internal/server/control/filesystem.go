/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package control

import (
	"context"
	"os"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/core"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/errs"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/filesystem"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/server/auth"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/workspace"
	commonpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/common"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type filesystemService struct {
	controlpb.UnimplementedFilesystemControlServiceServer
	core *core.Runtime
}

// open returns the root of the workspace and the path. The caller must call
// the function returned at the end.
func (s *filesystemService) open(ctx context.Context, wid, name string,
	clean func(string) (string, error)) (*workspace.Workspace, string, func(), error) {
	w, err := s.core.Workspaces.Get(auth.From(ctx).Identity, wid)
	if err != nil {
		return nil, "", nil, err
	}
	if name, err = clean(name); err != nil {
		return nil, "", nil, err
	}
	if err := w.Acquire(); err != nil {
		return nil, "", nil, err
	}
	return w, name, w.Release, nil
}

func (s *filesystemService) Stat(ctx context.Context, req *controlpb.StatRequest) (*controlpb.StatResponse, error) {
	w, p, done, err := s.open(ctx, req.WorkspaceId, req.Path, filesystem.Clean)
	if err != nil {
		return nil, err
	}
	defer done()
	root := w.Root()
	i, err := root.Lstat(p)
	if err != nil {
		return nil, errs.FromOS(err)
	}
	return &controlpb.StatResponse{Info: filesystem.Info(p, i)}, nil
}

func (s *filesystemService) ListDirectory(ctx context.Context, req *controlpb.ListDirectoryRequest) (*controlpb.ListDirectoryResponse, error) {
	w, p, done, err := s.open(ctx, req.WorkspaceId, req.Path, filesystem.Clean)
	if err != nil {
		return nil, err
	}
	defer done()
	root := w.Root()
	items, next, err := filesystem.List(root, p, req.Page.GetPageToken(), filesystem.PageSize(req.Page.GetPageSize()))
	if err != nil {
		return nil, errs.FromOS(err)
	}
	return &controlpb.ListDirectoryResponse{Entries: items, Page: &commonpb.PageResponse{NextPageToken: next}}, nil
}

func (s *filesystemService) CreateDirectory(ctx context.Context, req *controlpb.CreateDirectoryRequest) (*controlpb.CreateDirectoryResponse, error) {
	w, p, done, err := s.open(ctx, req.WorkspaceId, req.Path, filesystem.CleanEntry)
	if err != nil {
		return nil, err
	}
	defer done()
	root := w.Root()
	mode := os.FileMode(req.Mode & 0777)
	if mode == 0 {
		mode = 0755
	}
	u := w.RunAs()
	if req.Parents {
		err = filesystem.MkdirAll(root, p, mode, int(u.UID), int(u.GID))
	} else if err = root.Mkdir(p, mode); err == nil {
		err = root.Lchown(p, int(u.UID), int(u.GID))
	}
	return &controlpb.CreateDirectoryResponse{}, errs.FromOS(err)
}

func (s *filesystemService) Remove(ctx context.Context, req *controlpb.RemoveRequest) (*controlpb.RemoveResponse, error) {
	w, p, done, err := s.open(ctx, req.WorkspaceId, req.Path, filesystem.CleanEntry)
	if err != nil {
		return nil, err
	}
	defer done()
	root := w.Root()
	if req.Recursive {
		if _, err = root.Lstat(p); err == nil {
			err = root.RemoveAll(p)
		}
	} else {
		err = root.Remove(p)
	}
	return &controlpb.RemoveResponse{}, errs.FromOS(err)
}

func (s *filesystemService) Rename(ctx context.Context, req *controlpb.RenameRequest) (*controlpb.RenameResponse, error) {
	dst, err := filesystem.CleanEntry(req.Destination)
	if err != nil {
		return nil, err
	}
	w, src, done, err := s.open(ctx, req.WorkspaceId, req.Source, filesystem.CleanEntry)
	if err != nil {
		return nil, err
	}
	defer done()
	root := w.Root()
	return &controlpb.RenameResponse{}, errs.FromOS(root.Rename(src, dst))
}

func (s *filesystemService) Chmod(ctx context.Context, req *controlpb.ChmodRequest) (*controlpb.ChmodResponse, error) {
	if req.Mode > 0777 {
		return nil, errs.Invalid("only the permission bits are supported")
	}
	w, p, done, err := s.open(ctx, req.WorkspaceId, req.Path, filesystem.Clean)
	if err != nil {
		return nil, err
	}
	defer done()
	root := w.Root()
	return &controlpb.ChmodResponse{}, errs.FromOS(root.Chmod(p, os.FileMode(req.Mode)))
}

// Chown can assign the files only to the user of the executions, except for
// the administrators.
func (s *filesystemService) Chown(ctx context.Context, req *controlpb.ChownRequest) (*controlpb.ChownResponse, error) {
	w, p, done, err := s.open(ctx, req.WorkspaceId, req.Path, filesystem.Clean)
	if err != nil {
		return nil, err
	}
	defer done()
	if u := w.RunAs(); !auth.From(ctx).Identity.RuntimeAdmin() && (req.Uid != u.UID || req.Gid != u.GID) {
		return nil, status.Error(codes.PermissionDenied, "only an administrator can assign the files to another user")
	}
	root := w.Root()
	return &controlpb.ChownResponse{}, errs.FromOS(root.Lchown(p, int(req.Uid), int(req.Gid)))
}

func (s *filesystemService) Checksum(ctx context.Context, req *controlpb.ChecksumRequest) (*controlpb.ChecksumResponse, error) {
	w, p, done, err := s.open(ctx, req.WorkspaceId, req.Path, filesystem.CleanEntry)
	if err != nil {
		return nil, err
	}
	defer done()
	root := w.Root()
	sum, size, err := filesystem.Checksum(ctx, root, p, w.RunAs().UID)
	if err != nil {
		return nil, errs.FromOS(err)
	}
	return &controlpb.ChecksumResponse{Sha256: sum, Size: size}, nil
}

func (s *filesystemService) ReadLink(ctx context.Context, req *controlpb.ReadLinkRequest) (*controlpb.ReadLinkResponse, error) {
	w, p, done, err := s.open(ctx, req.WorkspaceId, req.Path, filesystem.CleanEntry)
	if err != nil {
		return nil, err
	}
	defer done()
	root := w.Root()
	t, err := root.Readlink(p)
	if err != nil {
		return nil, errs.FromOS(err)
	}
	return &controlpb.ReadLinkResponse{Target: t}, nil
}

func (s *filesystemService) Search(ctx context.Context, req *controlpb.SearchRequest) (*controlpb.SearchResponse, error) {
	w, p, done, err := s.open(ctx, req.WorkspaceId, req.Path, filesystem.Clean)
	if err != nil {
		return nil, err
	}
	defer done()
	root := w.Root()
	items, next, err := filesystem.Search(ctx, root, p, req.Pattern, req.Type,
		req.Page.GetPageToken(), filesystem.PageSize(req.Page.GetPageSize()))
	if err != nil {
		return nil, errs.FromOS(err)
	}
	return &controlpb.SearchResponse{Entries: items, Page: &commonpb.PageResponse{NextPageToken: next}}, nil
}
