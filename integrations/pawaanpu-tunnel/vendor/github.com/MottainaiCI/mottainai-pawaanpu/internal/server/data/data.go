/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package data implements the services of the data plane.
package data

import (
	"context"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/core"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/server/auth"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/transfers"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
	datapb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/data"

	"google.golang.org/grpc"
)

const (
	upload  = controlpb.TransferDirection_TRANSFER_DIRECTION_UPLOAD
	fetch   = controlpb.TransferDirection_TRANSFER_DIRECTION_FETCH
	archive = controlpb.TransferKind_TRANSFER_KIND_ARCHIVE
	file    = controlpb.TransferKind_TRANSFER_KIND_FILE
	rootfs  = controlpb.TransferKind_TRANSFER_KIND_ROOTFS
)

// Register adds all the services of the data plane.
func Register(c *core.Runtime) func(grpc.ServiceRegistrar) {
	return func(r grpc.ServiceRegistrar) {
		datapb.RegisterArchiveTransferServiceServer(r, &archiveService{core: c})
		datapb.RegisterFileTransferServiceServer(r, &fileService{core: c})
		datapb.RegisterRootfsTransferServiceServer(r, &rootfsService{core: c})
	}
}

// connect uses the authorization of the control plane. The metadata contain
// only the id and the token: the path can't be modified here.
func connect(c *core.Runtime, ctx context.Context, d controlpb.TransferDirection, k controlpb.TransferKind) (*transfers.Stream, context.CancelFunc, error) {
	a := auth.From(ctx)
	ctx, cancel := context.WithTimeout(ctx, c.Config.Planes.Data.MaxDuration)
	s, err := c.Transfers.Connect(ctx, a.Identity, a.Session.ID, auth.Metadata(ctx, protocol.MetadataTransfer),
		auth.Metadata(ctx, protocol.MetadataTransferToken), d, k, a.Interrupt)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	return s, cancel, nil
}

func doUpload(c *core.Runtime, k controlpb.TransferKind, stream grpc.ClientStreamingServer[datapb.UploadChunk, datapb.UploadResult]) error {
	s, cancel, err := connect(c, stream.Context(), upload, k)
	if err != nil {
		return err
	}
	defer cancel()
	res, err := s.Upload(stream.Recv)
	if err != nil {
		return err
	}
	return stream.SendAndClose(res)
}

func doFetch(c *core.Runtime, k controlpb.TransferKind, stream grpc.ServerStreamingServer[datapb.FetchChunk]) error {
	s, cancel, err := connect(c, stream.Context(), fetch, k)
	if err != nil {
		return err
	}
	defer cancel()
	return s.Fetch(stream.Send)
}

type archiveService struct {
	datapb.UnimplementedArchiveTransferServiceServer
	core *core.Runtime
}

func (s *archiveService) UploadArchive(stream grpc.ClientStreamingServer[datapb.UploadChunk, datapb.UploadResult]) error {
	return doUpload(s.core, archive, stream)
}

func (s *archiveService) FetchArchive(_ *datapb.FetchRequest, stream grpc.ServerStreamingServer[datapb.FetchChunk]) error {
	return doFetch(s.core, archive, stream)
}

type fileService struct {
	datapb.UnimplementedFileTransferServiceServer
	core *core.Runtime
}

func (s *fileService) UploadFile(stream grpc.ClientStreamingServer[datapb.UploadChunk, datapb.UploadResult]) error {
	return doUpload(s.core, file, stream)
}

func (s *fileService) FetchFile(_ *datapb.FetchRequest, stream grpc.ServerStreamingServer[datapb.FetchChunk]) error {
	return doFetch(s.core, file, stream)
}

type rootfsService struct {
	datapb.UnimplementedRootfsTransferServiceServer
	core *core.Runtime
}

func (s *rootfsService) UploadRootfs(stream grpc.ClientStreamingServer[datapb.UploadChunk, datapb.UploadResult]) error {
	return doUpload(s.core, rootfs, stream)
}
