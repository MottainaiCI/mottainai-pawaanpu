/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package pawaanpu

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/archive"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/archive/tarformers"
	"github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol"
	commonpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/common"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
	datapb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/data"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

const (
	kindArchive = controlpb.TransferKind_TRANSFER_KIND_ARCHIVE
	kindFile    = controlpb.TransferKind_TRANSFER_KIND_FILE
)

// ErrIntegrity is returned if the data received are not valid.
var ErrIntegrity = errors.New("checksum of the transfer not valid")

type transferOptions struct {
	compression commonpb.Compression
	policy      controlpb.DestinationPolicy
	progress    func(wireBytes uint64)
	started     func(transferID string)
	mode        uint32
	size        uint64
	limits      tarformers.Limits
	raw         bool // Already compressed.
}

// TransferOption modifies a transfer.
type TransferOption func(*transferOptions)

// WithCompression selects the algorithm, by default that of the runtime.
func WithCompression(c commonpb.Compression) TransferOption {
	return func(o *transferOptions) { o.compression = c }
}

// WithPolicy defines what to do if the destination on the runtime exists.
func WithPolicy(p controlpb.DestinationPolicy) TransferOption {
	return func(o *transferOptions) { o.policy = p }
}

// WithProgress is called with the bytes of the stream transferred.
func WithProgress(f func(wireBytes uint64)) TransferOption {
	return func(o *transferOptions) { o.progress = f }
}

// WithStarted is called with the id of the transfer, before the data.
func WithStarted(f func(transferID string)) TransferOption {
	return func(o *transferOptions) { o.started = f }
}

// WithFileMode defines the permissions of the file uploaded.
func WithFileMode(mode os.FileMode) TransferOption {
	return func(o *transferOptions) { o.mode = uint32(mode.Perm()) }
}

// WithLimits defines the limits of the archive fetched.
func WithLimits(l tarformers.Limits) TransferOption {
	return func(o *transferOptions) { o.limits = l }
}

func newTransferOptions(opts []TransferOption) *transferOptions {
	o := &transferOptions{}
	for _, f := range opts {
		f(o)
	}
	return o
}

func (o *transferOptions) report(n uint64) {
	if o.progress != nil {
		o.progress(n)
	}
}

// ArchivesClient transfers the directories.
type ArchivesClient struct{ c *Client }

// Upload copies the content of a local directory to a directory of the
// workspace. By default the files are merged with those existing.
func (a *ArchivesClient) Upload(ctx context.Context, workspaceID, source, destination string, opts ...TransferOption) error {
	if info, err := os.Stat(source); err != nil {
		return err
	} else if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", source)
	}
	return a.c.upload(ctx, workspaceID, destination, kindArchive, newTransferOptions(opts),
		func(ctx context.Context, w io.Writer) error { return tarformers.Create(ctx, w, source) })
}

// UploadTar copies the content of a tar stream (not compressed).
func (a *ArchivesClient) UploadTar(ctx context.Context, workspaceID string, tar io.Reader, destination string, opts ...TransferOption) error {
	return a.c.upload(ctx, workspaceID, destination, kindArchive, newTransferOptions(opts), copyFrom(tar))
}

// Fetch copies the content of a directory of the workspace to a local
// directory. The files are extracted on a temporary directory and moved only
// if the transfer is valid.
func (a *ArchivesClient) Fetch(ctx context.Context, workspaceID, source, destination string, opts ...TransferOption) error {
	destination, err := filepath.Abs(destination)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(destination), ".pawaanpu-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	o := newTransferOptions(opts)
	err = a.c.fetch(ctx, workspaceID, source, kindArchive, o, func(ctx context.Context, r io.Reader) error {
		_, err := tarformers.Extract(ctx, r, tmp, tarformers.Options{Limits: o.limits, UID: -1, GID: -1})
		return err
	})
	if err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0755); err != nil {
		return err
	}
	return mergeLocal(tmp, destination)
}

// FetchTar writes the tar stream (not compressed) of a directory. The content
// must be used only if the error is nil.
func (a *ArchivesClient) FetchTar(ctx context.Context, workspaceID, source string, tar io.Writer, opts ...TransferOption) error {
	return a.c.fetch(ctx, workspaceID, source, kindArchive, newTransferOptions(opts), copyTo(tar))
}

func mergeLocal(source, destination string) error {
	info, err := os.Lstat(destination)
	if errors.Is(err, fs.ErrNotExist) {
		return os.Rename(source, destination)
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", destination)
	}
	entries, err := os.ReadDir(source)
	if err != nil {
		return err
	}
	for _, e := range entries {
		src, dst := filepath.Join(source, e.Name()), filepath.Join(destination, e.Name())
		if e.IsDir() {
			err = mergeLocal(src, dst)
		} else {
			err = os.Rename(src, dst)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// FilesClient transfers the content of a file.
type FilesClient struct{ c *Client }

// Upload copies a local file.
func (f *FilesClient) Upload(ctx context.Context, workspaceID, source, destination string, opts ...TransferOption) error {
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", source)
	}
	o := newTransferOptions(opts)
	if o.mode == 0 {
		o.mode = uint32(info.Mode().Perm())
	}
	o.size = uint64(info.Size())
	return f.c.upload(ctx, workspaceID, destination, kindFile, o, copyFrom(in))
}

// Write creates or replaces a file with the content of the reader.
func (f *FilesClient) Write(ctx context.Context, workspaceID, destination string, content io.Reader, opts ...TransferOption) error {
	return f.c.upload(ctx, workspaceID, destination, kindFile, newTransferOptions(opts), copyFrom(content))
}

// Fetch copies a file of the workspace to a local file, replaced only if the
// transfer is valid.
func (f *FilesClient) Fetch(ctx context.Context, workspaceID, source, destination string, opts ...TransferOption) error {
	info, err := f.c.Filesystem.Stat(ctx, workspaceID, source)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(destination), ".pawaanpu-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if err := f.Read(ctx, workspaceID, source, tmp, opts...); err != nil {
		return err
	}
	if err := tmp.Chmod(os.FileMode(info.Mode).Perm()); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), destination)
}

// Read writes the content of a file. The content must be used only if the
// error is nil.
func (f *FilesClient) Read(ctx context.Context, workspaceID, source string, content io.Writer, opts ...TransferOption) error {
	return f.c.fetch(ctx, workspaceID, source, kindFile, newTransferOptions(opts), copyTo(content))
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *ctxReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

func copyFrom(r io.Reader) func(context.Context, io.Writer) error {
	return func(ctx context.Context, w io.Writer) error {
		_, err := io.Copy(w, &ctxReader{ctx, r})
		return err
	}
}

func copyTo(w io.Writer) func(context.Context, io.Reader) error {
	return func(ctx context.Context, r io.Reader) error {
		_, err := io.Copy(w, &ctxReader{ctx, r})
		return err
	}
}

// open adds the authorization of a transfer.
func (c *Client) open(ctx context.Context, p *controlpb.PrepareTransferResponse, o *transferOptions) context.Context {
	if o.started != nil {
		o.started(p.Transfer.Id)
	}
	return metadata.AppendToOutgoingContext(ctx, protocol.MetadataTransfer, p.Transfer.Id,
		protocol.MetadataTransferToken, p.TransferToken)
}

// abort tells to the runtime that a transfer was interrupted by the client.
func (c *Client) abort(ctx context.Context, id string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = c.Transfers.Cancel(ctx, id)
}

type sender struct {
	stream grpc.ClientStreamingClient[datapb.UploadChunk, datapb.UploadResult]
	h      hash.Hash
	total  uint64
	buf    []byte
	opts   *transferOptions
}

func (s *sender) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		c := min(len(p), cap(s.buf)-len(s.buf))
		s.buf = append(s.buf, p[:c]...)
		p = p[c:]
		if len(s.buf) == cap(s.buf) {
			if err := s.flush(); err != nil {
				return 0, err
			}
		}
	}
	return n, nil
}

func (s *sender) flush() error {
	if len(s.buf) == 0 {
		return nil
	}
	if err := s.stream.Send(&datapb.UploadChunk{Payload: &datapb.UploadChunk_Data{Data: s.buf}}); err != nil {
		return err
	}
	s.h.Write(s.buf)
	s.total += uint64(len(s.buf))
	s.opts.report(s.total)
	// The message can't be modified after the send.
	s.buf = make([]byte, 0, cap(s.buf))
	return nil
}

func (c *Client) upload(ctx context.Context, ws, dest string, kind controlpb.TransferKind, o *transferOptions,
	produce func(context.Context, io.Writer) error) (err error) {
	p, err := call(c, ctx, c.Transfers.rpc.PrepareUpload, &controlpb.PrepareUploadRequest{WorkspaceId: ws,
		Destination: dest, Kind: kind, Compression: o.compression, Policy: o.policy, FileMode: o.mode, ExpectedSize: o.size})
	if err != nil {
		return err
	}
	return c.send(ctx, p, kind, o, produce)
}

// send uploads the data of a transfer prepared.
func (c *Client) send(ctx context.Context, p *controlpb.PrepareTransferResponse, kind controlpb.TransferKind, o *transferOptions,
	produce func(context.Context, io.Writer) error) (err error) {
	parent := ctx
	ctx, cancel := context.WithCancel(c.open(ctx, p, o))
	defer cancel()
	conn := c.conn.Data()
	var stream grpc.ClientStreamingClient[datapb.UploadChunk, datapb.UploadResult]
	switch kind {
	case kindArchive:
		stream, err = datapb.NewArchiveTransferServiceClient(conn).UploadArchive(ctx)
	case controlpb.TransferKind_TRANSFER_KIND_ROOTFS:
		stream, err = datapb.NewRootfsTransferServiceClient(conn).UploadRootfs(ctx)
	default:
		stream, err = datapb.NewFileTransferServiceClient(conn).UploadFile(ctx)
	}
	if err != nil {
		return wrapError(err)
	}
	s := &sender{stream: stream, h: sha256.New(), buf: make([]byte, 0, p.ChunkSize), opts: o}
	compression := p.Transfer.Compression
	if o.raw {
		compression = archive.None
	}
	z, err := archive.NewWriter(s, compression)
	if err != nil {
		return err
	}
	err = produce(ctx, z)
	if cerr := z.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = s.flush()
	}
	if err == nil {
		err = stream.Send(&datapb.UploadChunk{Payload: &datapb.UploadChunk_Trailer{
			Trailer: &datapb.Trailer{Sha256: hex.EncodeToString(s.h.Sum(nil)), Size: s.total}}})
	}
	if err != nil && !errors.Is(err, io.EOF) {
		cancel()
		c.abort(parent, p.Transfer.Id)
		return wrapError(err)
	}
	// With io.EOF the runtime closed the stream: the error is here.
	if _, rerr := stream.CloseAndRecv(); rerr != nil {
		if parent.Err() != nil {
			c.abort(parent, p.Transfer.Id)
		}
		return wrapError(rerr)
	}
	return wrapError(err)
}

func (c *Client) fetch(ctx context.Context, ws, source string, kind controlpb.TransferKind, o *transferOptions,
	consume func(context.Context, io.Reader) error) error {
	p, err := call(c, ctx, c.Transfers.rpc.PrepareFetch, &controlpb.PrepareFetchRequest{WorkspaceId: ws,
		Source: source, Kind: kind, Compression: o.compression})
	if err != nil {
		return err
	}
	parent := ctx
	ctx, cancel := context.WithCancel(c.open(ctx, p, o))
	defer cancel()
	conn := c.conn.Data()
	var stream grpc.ServerStreamingClient[datapb.FetchChunk]
	if kind == kindArchive {
		stream, err = datapb.NewArchiveTransferServiceClient(conn).FetchArchive(ctx, &datapb.FetchRequest{})
	} else {
		stream, err = datapb.NewFileTransferServiceClient(conn).FetchFile(ctx, &datapb.FetchRequest{})
	}
	if err != nil {
		return wrapError(err)
	}

	pr, pw := io.Pipe()
	consumed := make(chan error, 1)
	go func() {
		err := func() error {
			z, err := archive.NewReader(pr, p.Transfer.Compression)
			if err != nil {
				return err
			}
			defer z.Close()
			if err := consume(ctx, z); err != nil {
				return err
			}
			_, err = io.Copy(io.Discard, pr)
			return err
		}()
		if err != nil {
			pr.CloseWithError(err)
		}
		consumed <- err
	}()
	err = receive(stream, pw, o)
	pw.CloseWithError(err) // nil is the end of the stream.
	cerr := <-consumed
	if err == nil {
		err = cerr
	}
	if err != nil {
		cancel()
		c.abort(parent, p.Transfer.Id)
	}
	return wrapError(err)
}

func receive(stream grpc.ServerStreamingClient[datapb.FetchChunk], w io.Writer, o *transferOptions) error {
	h, total := sha256.New(), uint64(0)
	for {
		m, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("%w: incomplete stream", ErrIntegrity)
		}
		if err != nil {
			return err
		}
		switch d := m.Payload.(type) {
		case *datapb.FetchChunk_Data:
			h.Write(d.Data)
			total += uint64(len(d.Data))
			if _, err := w.Write(d.Data); err != nil {
				return err
			}
			o.report(total)
		case *datapb.FetchChunk_Trailer:
			if d.Trailer.Size != total || d.Trailer.Sha256 != hex.EncodeToString(h.Sum(nil)) {
				return ErrIntegrity
			}
			// Wait the end of the RPC: the runtime completes the transfer.
			if _, err := stream.Recv(); !errors.Is(err, io.EOF) {
				return err
			}
			return nil
		}
	}
}
