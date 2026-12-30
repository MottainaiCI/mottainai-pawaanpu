/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package pawaanpu

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/archive"
	commonpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/common"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"

	"google.golang.org/protobuf/types/known/durationpb"
)

// IsolationClient manages the isolation profiles. The workspaces existing
// aren't modified by the changes.
type IsolationClient struct {
	c   *Client
	rpc controlpb.IsolationServiceClient
}

// Clean removes the workspaces of a profile, with their files.
type Clean struct {
	// Idle is the time without operations before the removal of a workspace,
	// default 10 minutes. Use a negative value for no wait.
	Idle time.Duration
	// MaxWait is the time after which they are removed also if they are in use,
	// default 1 hour. Use a negative value for no wait.
	MaxWait time.Duration
}

// Proto returns the options of the requests, nil without a cleaning.
func (c *Clean) Proto() *controlpb.CleanOptions { return c.proto() }

func (c *Clean) proto() *controlpb.CleanOptions {
	if c == nil {
		return nil
	}
	ans := &controlpb.CleanOptions{}
	if c.Idle != 0 {
		ans.Idle = durationpb.New(max(c.Idle, 0))
	}
	if c.MaxWait != 0 {
		ans.MaxWait = durationpb.New(max(c.MaxWait, 0))
	}
	return ans
}

// List returns the profiles available for the client, or all of them if it can
// manage them.
func (i *IsolationClient) List(ctx context.Context) ([]*controlpb.Profile, error) {
	resp, err := call(i.c, ctx, i.rpc.ListProfiles, &controlpb.ListProfilesRequest{})
	return resp.GetProfiles(), err
}

// Summaries returns only what is useful to select a profile, without the paths
// and the clients visible to those that manage them.
func Summaries(profiles []*controlpb.Profile) []*controlpb.Profile {
	ans := make([]*controlpb.Profile, 0, len(profiles))
	for _, p := range profiles {
		ans = append(ans, &controlpb.Profile{Name: p.Name, State: p.State, Mode: p.Mode, Network: p.Network, Root: p.Root,
			Arch: p.Arch, HasRootfs: p.HasRootfs})
	}
	return ans
}

func (i *IsolationClient) Get(ctx context.Context, name string) (*controlpb.Profile, error) {
	resp, err := call(i.c, ctx, i.rpc.GetProfile, &controlpb.GetProfileRequest{Name: name})
	return resp.GetProfile(), err
}

// Create creates a profile, as a copy of another one if from is defined. rootfs is
// optional: see Update.
func (i *IsolationClient) Create(ctx context.Context, name, from string, change *controlpb.ProfileChange, rootfs io.Reader,
	opts ...TransferOption) (*controlpb.Profile, error) {
	req := &controlpb.CreateProfileRequest{Name: name, From: from, Change: change}
	if rootfs != nil {
		return i.upload(ctx, name, &controlpb.PrepareRootfsRequest{Operation: &controlpb.PrepareRootfsRequest_Create{Create: req}}, rootfs, opts)
	}
	resp, err := call(i.c, ctx, i.rpc.CreateProfile, req)
	return resp.GetProfile(), err
}

// Update modifies a profile for the new workspaces. rootfs, optional, is the tar
// of a complete root filesystem, also compressed with gzip or zstd: it replaces
// the previous one. With clean the workspaces created before are removed.
// With a reader that blocks, i.e. a pipe, it must be closed to end before.
func (i *IsolationClient) Update(ctx context.Context, name string, change *controlpb.ProfileChange, rootfs io.Reader, clean *Clean,
	opts ...TransferOption) (*controlpb.Profile, error) {
	return i.Apply(ctx, &controlpb.UpdateProfileRequest{Name: name, Change: change, Clean: clean.proto()}, rootfs, opts...)
}

// Apply is Update with all the fields of the request, i.e. to modify together the
// rootfs and the number of the revisions.
func (i *IsolationClient) Apply(ctx context.Context, req *controlpb.UpdateProfileRequest, rootfs io.Reader,
	opts ...TransferOption) (*controlpb.Profile, error) {
	if rootfs != nil {
		return i.upload(ctx, req.Name, &controlpb.PrepareRootfsRequest{Operation: &controlpb.PrepareRootfsRequest_Update{Update: req}}, rootfs, opts)
	}
	resp, err := call(i.c, ctx, i.rpc.UpdateProfile, req)
	return resp.GetProfile(), err
}

// SetRevisions modifies the number of the previous rootfs maintained for a
// profile: those in excess are deleted. With nil it's that of the configuration.
func (i *IsolationClient) SetRevisions(ctx context.Context, name string, max *uint32) (*controlpb.Profile, error) {
	resp, err := call(i.c, ctx, i.rpc.UpdateProfile, &controlpb.UpdateProfileRequest{Name: name,
		Revisions: &controlpb.RevisionsLimit{Max: max}})
	return resp.GetProfile(), err
}

// Rollback puts in use a rootfs uploaded before, from the revisions of the
// profile. With 0 it's that with the number before the one in use.
func (i *IsolationClient) Rollback(ctx context.Context, name string, revision uint32, clean *Clean) (*controlpb.Profile, error) {
	resp, err := call(i.c, ctx, i.rpc.RollbackRootfs, &controlpb.RollbackRootfsRequest{Name: name, Revision: revision, Clean: clean.proto()})
	return resp.GetProfile(), err
}

// detect returns the compression of an archive from its first bytes.
func detect(r *bufio.Reader) (commonpb.Compression, error) {
	head, err := r.Peek(6)
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, err
	}
	switch {
	case bytes.HasPrefix(head, []byte("\x1f\x8b")):
		return archive.Gzip, nil
	case bytes.HasPrefix(head, []byte("\x28\xb5\x2f\xfd")):
		return archive.Zstd, nil
	case bytes.HasPrefix(head, []byte("\xfd7zXZ\x00")), bytes.HasPrefix(head, []byte("BZh")):
		return 0, errors.New("compression of the archive not supported: use gzip, zstd or none")
	}
	return archive.None, nil
}

func (i *IsolationClient) upload(ctx context.Context, name string, req *controlpb.PrepareRootfsRequest, rootfs io.Reader,
	opts []TransferOption) (*controlpb.Profile, error) {
	o, r := newTransferOptions(opts), bufio.NewReaderSize(rootfs, 64<<10)
	compression, err := detect(r)
	if err != nil {
		return nil, err
	}
	if req.Compression = o.compression; compression != archive.None {
		// Sent as it is: the checksum is that of the file.
		req.Compression, o.raw = compression, true
	}
	p, err := call(i.c, ctx, i.rpc.PrepareRootfs, req)
	if err != nil {
		return nil, err
	}
	if err := i.c.send(ctx, p, controlpb.TransferKind_TRANSFER_KIND_ROOTFS, o, copyFrom(r)); err != nil {
		return nil, err
	}
	return i.Get(ctx, name)
}

// Remove removes a profile without workspaces, or with clean removes also them.
// It returns false if the profile will be removed at the end of the cleaning.
func (i *IsolationClient) Remove(ctx context.Context, name string, clean *Clean) (bool, error) {
	resp, err := call(i.c, ctx, i.rpc.RemoveProfile, &controlpb.RemoveProfileRequest{Name: name, Clean: clean.proto()})
	return resp.GetRemoved(), err
}

// Drain stops the creation of workspaces. With clean it removes the existing ones.
func (i *IsolationClient) Drain(ctx context.Context, name string, clean *Clean) (*controlpb.Profile, error) {
	resp, err := call(i.c, ctx, i.rpc.DrainProfile, &controlpb.DrainProfileRequest{Name: name, Clean: clean.proto()})
	return resp.GetProfile(), err
}

// Undrain makes a profile available and stops its cleaning and its removal.
func (i *IsolationClient) Undrain(ctx context.Context, name string) (*controlpb.Profile, error) {
	resp, err := call(i.c, ctx, i.rpc.UndrainProfile, &controlpb.UndrainProfileRequest{Name: name})
	return resp.GetProfile(), err
}

// Reload reads the files modified on the machine of the runtime.
func (i *IsolationClient) Reload(ctx context.Context) (*controlpb.ReloadProfilesResponse, error) {
	return call(i.c, ctx, i.rpc.ReloadProfiles, &controlpb.ReloadProfilesRequest{})
}
