/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package archive contains the compression of the streams and the creation of
// the archives of the workspaces.
package archive

import (
	"fmt"
	"io"

	commonpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/common"

	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zstd"
)

// Compression is the algorithm of a stream.
type Compression = commonpb.Compression

const (
	None = commonpb.Compression_COMPRESSION_NONE
	Gzip = commonpb.Compression_COMPRESSION_GZIP
	Zstd = commonpb.Compression_COMPRESSION_ZSTD

	// Max memory used by the window of a zstd stream: a larger window is
	// refused.
	maxWindow = 32 << 20
)

// Supported contains the algorithms available.
var Supported = []Compression{None, Gzip, Zstd}

// ParseCompression returns the algorithm from the name (none, gzip, zstd).
func ParseCompression(s string) (Compression, error) {
	switch s {
	case "none":
		return None, nil
	case "gzip", "gz":
		return Gzip, nil
	case "zstd", "zst":
		return Zstd, nil
	case "":
		return commonpb.Compression_COMPRESSION_UNSPECIFIED, nil
	}
	return 0, fmt.Errorf("unsupported compression %q", s)
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

// NewWriter compresses the data written. Close completes the stream without
// closing w.
func NewWriter(w io.Writer, c Compression) (io.WriteCloser, error) {
	switch c {
	case None:
		return nopWriteCloser{w}, nil
	case Gzip:
		return gzip.NewWriter(w), nil
	case Zstd:
		return zstd.NewWriter(w, zstd.WithEncoderConcurrency(2))
	}
	return nil, fmt.Errorf("unsupported compression %s", c)
}

// NewReader decompresses the data of r. The checksum of the algorithm is
// verified at the end of the stream.
func NewReader(r io.Reader, c Compression) (io.ReadCloser, error) {
	switch c {
	case None:
		return io.NopCloser(r), nil
	case Gzip:
		return gzip.NewReader(r)
	case Zstd:
		d, err := zstd.NewReader(r, zstd.WithDecoderMaxWindow(maxWindow), zstd.WithDecoderConcurrency(2))
		if err != nil {
			return nil, err
		}
		return d.IOReadCloser(), nil
	}
	return nil, fmt.Errorf("unsupported compression %s", c)
}
