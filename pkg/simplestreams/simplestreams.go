/*
Copyright © 2019-2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package simplestreams reads the images for virtual machines of a server with
// the protocol simplestreams, as those of Incus, LXD and Ubuntu, or a tree
// created by simplestreams-builder.
package simplestreams

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	indexPath = "streams/v1/index.json"
	maxFile   = 128 << 20
	timeout   = 2 * time.Minute
)

// The structures are those of simplestreams-builder, with only the fields used.

// Stream is the file index.json.
type Stream struct {
	Format string                 `json:"format"`
	Index  map[string]StreamIndex `json:"index"`
}

// StreamIndex is a list of products of the index.
type StreamIndex struct {
	DataType string   `json:"datatype"`
	Path     string   `json:"path"`
	Format   string   `json:"format,omitempty"`
	Products []string `json:"products"`
}

// Products is the file with the images.
type Products struct {
	DataType string             `json:"datatype"`
	Format   string             `json:"format"`
	Products map[string]Product `json:"products"`
}

// Product is a system for an architecture.
type Product struct {
	Aliases         string                    `json:"aliases"`
	Architecture    string                    `json:"arch"`
	OperatingSystem string                    `json:"os"`
	Release         string                    `json:"release"`
	ReleaseTitle    string                    `json:"release_title"`
	Variant         string                    `json:"variant,omitempty"`
	Versions        map[string]ProductVersion `json:"versions"`
}

// ProductVersion is a build of a product.
type ProductVersion struct {
	Items map[string]ProductVersionItem `json:"items"`
}

// ProductVersionItem is a file.
type ProductVersionItem struct {
	FileType   string `json:"ftype"`
	Path       string `json:"path"`
	HashSha256 string `json:"sha256,omitempty"`
	Size       int64  `json:"size"`
}

// diskTypes are the disks of virtual machines, in qcow2 format, by preference:
// they are those of LXD and Incus.
var diskTypes = []string{"disk1.img", "disk-kvm.img", "uefi1.img"}

// Image is a disk for virtual machines.
type Image struct {
	Product string   `json:"product"`
	Aliases []string `json:"aliases"`
	OS      string   `json:"os"`
	Release string   `json:"release"`
	Title   string   `json:"release_title,omitempty"`
	Variant string   `json:"variant,omitempty"`
	Arch    string   `json:"arch"`
	Version string   `json:"version"`
	URL     string   `json:"url"`
	SHA256  string   `json:"sha256"`
	Size    int64    `json:"size"`
	// UEFI is true for the images of distrobuilder: they don't start with a
	// BIOS.
	UEFI bool `json:"uefi"`
}

// Match returns true if the image has an alias. The variant default can be
// omitted.
func (i *Image) Match(alias string) bool {
	return i.Product == alias || slices.ContainsFunc(i.Aliases, func(a string) bool {
		return a == alias || strings.TrimSuffix(a, "/default") == alias
	})
}

// Client reads the images of a server.
type Client struct {
	URL  string
	HTTP *http.Client // Default http.DefaultClient.
}

func (c *Client) get(ctx context.Context, path string, v any) error {
	u, err := c.resolve(path)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	h := c.HTTP
	if h == nil {
		h = http.DefaultClient
	}
	res, err := h.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: the server answered %s", u, res.Status)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, maxFile+1))
	if err != nil {
		return fmt.Errorf("%s: %w", u, err)
	}
	if len(data) > maxFile {
		return fmt.Errorf("%s: the file is too large", u)
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%s: invalid answer: %w", u, err)
	}
	return nil
}

// resolve returns the URL of a file: as for Incus, it's relative to the server
// and it can be outside of its directory, i.e. ../other/disk.qcow2.
func (c *Client) resolve(path string) (string, error) {
	if path == "" {
		return "", errors.New("file without a path")
	}
	return url.JoinPath(c.URL, path)
}

// Images returns the images for virtual machines, from the last version.
func (c *Client) Images(ctx context.Context) ([]*Image, error) {
	index := Stream{}
	if err := c.get(ctx, indexPath, &index); err != nil {
		return nil, err
	}
	ans := []*Image{}
	paths := map[string]bool{}
	for _, i := range index.Index {
		if i.DataType != "image-downloads" || len(i.Products) == 0 || paths[i.Path] {
			continue
		}
		paths[i.Path] = true
		p := Products{}
		if err := c.get(ctx, i.Path, &p); err != nil {
			return nil, err
		}
		for name, v := range p.Products {
			l, err := c.images(name, &v)
			if err != nil {
				return nil, err
			}
			ans = append(ans, l...)
		}
	}
	slices.SortFunc(ans, func(a, b *Image) int {
		if n := strings.Compare(a.Product, b.Product); n != 0 {
			return n
		}
		return strings.Compare(b.Version, a.Version)
	})
	return ans, nil
}

func (c *Client) images(name string, p *Product) ([]*Image, error) {
	ans := []*Image{}
	for version, v := range p.Versions {
		// As Incus: the name of a version starts with its date.
		if len(version) < 8 {
			continue
		}
		if _, err := time.Parse("20060102", version[:8]); err != nil {
			continue
		}
		item, ok := disk(&v)
		if !ok {
			continue
		}
		u, err := c.resolve(item.Path)
		if err != nil {
			return nil, fmt.Errorf("product %s: %w", name, err)
		}
		i := &Image{Product: name, Aliases: []string{}, OS: p.OperatingSystem, Release: p.Release, Title: p.ReleaseTitle,
			Variant: p.Variant, Arch: p.Architecture, Version: version, URL: u, SHA256: item.HashSha256, Size: item.Size}
		i.UEFI = item.FileType == "disk-kvm.img" && slices.ContainsFunc(slices.Collect(maps.Values(v.Items)), func(i ProductVersionItem) bool { return i.FileType == "incus.tar.xz" })
		for _, a := range strings.Split(p.Aliases, ",") {
			if a = strings.TrimSpace(a); a != "" {
				i.Aliases = append(i.Aliases, a)
			}
		}
		ans = append(ans, i)
	}
	return ans, nil
}

// disk returns the disk of a version: without the checksum it isn't usable.
func disk(v *ProductVersion) (ProductVersionItem, bool) {
	for _, t := range diskTypes {
		for _, i := range v.Items {
			if i.FileType == t && i.HashSha256 != "" {
				return i, true
			}
		}
	}
	return ProductVersionItem{}, false
}
