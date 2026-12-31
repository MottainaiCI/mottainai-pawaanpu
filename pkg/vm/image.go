/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package vm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	maxImage = 64 << 30
	// stalled is the max time without data of a download.
	stalled = time.Minute
	// keepUnused is the time after that an image not used is removed.
	keepUnused = 7 * 24 * time.Hour
)

var (
	imageName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	imageSum  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// cached are the files created by Images: <name>-<digest>[-<digest>].img.
	cached = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*-[0-9a-f]{16}(-[0-9a-f]{16})?\.img(\.tmp|\.log)?$`)
)

// Image is the disk with the system: a file of the host, written in YAML as a
// string, or a file to download, with name, url and sha256.
type Image struct {
	Path string
	// Name identifies the image downloaded: two images with the same name must
	// have the same checksum.
	Name   string
	URL    string
	SHA256 string
}

type remoteImage struct {
	Name   string `yaml:"name"`
	URL    string `yaml:"url"`
	SHA256 string `yaml:"sha256"`
}

// UnmarshalYAML reads the path or the options of the download.
func (i *Image) UnmarshalYAML(n *yaml.Node) error {
	*i = Image{}
	if n.Kind == yaml.ScalarNode {
		return n.Decode(&i.Path)
	}
	r := remoteImage{}
	if err := n.Decode(&r); err != nil {
		return err
	}
	// The check of the unknown fields isn't propagated by the decoder.
	for k := 0; k+1 < len(n.Content); k += 2 {
		if v := n.Content[k].Value; v != "name" && v != "url" && v != "sha256" {
			return fmt.Errorf("line %d: field %s not found in image: use name, url and sha256", n.Content[k].Line, v)
		}
	}
	i.Name, i.URL, i.SHA256 = r.Name, r.URL, r.SHA256
	if *i == (Image{}) {
		return errors.New("the option image is empty")
	}
	return nil
}

// MarshalYAML writes the format read by UnmarshalYAML.
func (i Image) MarshalYAML() (any, error) {
	if i.remote() {
		return remoteImage{i.Name, i.URL, i.SHA256}, nil
	}
	return i.Path, nil
}

// IsZero is used by omitempty.
func (i Image) IsZero() bool { return i == Image{} }

func (i *Image) remote() bool { return i.Name != "" || i.URL != "" || i.SHA256 != "" }

func (i *Image) validate() error {
	if !i.remote() {
		if strings.Contains(i.Path, "://") {
			return errors.New("an image to download needs the options name, url and sha256")
		}
		if !filepath.IsAbs(i.Path) {
			return errors.New("the option image must be an absolute path")
		}
		return nil
	}
	if !imageName.MatchString(i.Name) {
		return fmt.Errorf("invalid image.name %q: use letters, numbers, dots, - and _", i.Name)
	}
	if u, err := url.Parse(i.URL); err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" {
		return errors.New("invalid image.url: use http or https")
	}
	i.SHA256 = strings.ToLower(i.SHA256)
	if !imageSum.MatchString(i.SHA256) {
		return errors.New("image.sha256 is mandatory: 64 hexadecimal digits")
	}
	return nil
}

// Images keeps the images downloaded and those prepared by a Setup.
type Images struct {
	Dir string
	// Log receives the progress of the operations.
	Log func(string)
}

func (s *Images) log(format string, args ...any) {
	if s.Log != nil {
		s.Log(fmt.Sprintf(format, args...))
	}
}

// Check verifies the images of more machines, already validated: the files of
// the host must exist, and a name can't be used for different images.
func (s *Images) Check(l map[string]*QEMU) error {
	sums := map[string]string{}
	for _, q := range l {
		i := q.Image
		if _, _, err := s.files(q); err != nil {
			return err
		}
		if !i.remote() {
			if err := readable(i.Path); err != nil {
				return err
			}
			continue
		}
		if sum, ok := sums[i.Name]; ok && sum != i.SHA256 {
			return fmt.Errorf("the image %s is defined with different checksums: use another name", i.Name)
		}
		sums[i.Name] = i.SHA256
	}
	return nil
}

func readable(file string) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	return f.Close()
}

// files returns the path of the image and of the one prepared, that is empty
// without a setup.
func (s *Images) files(q *QEMU) (base, prepared string, err error) {
	name, id := q.Image.Name, q.Image.SHA256
	if q.Image.remote() {
		base = filepath.Join(s.Dir, name+"-"+id[:16]+".img")
	} else {
		base = q.Image.Path
		if q.Setup == nil {
			return base, "", nil
		}
		// A file replaced by the administrator is prepared again.
		i, err := os.Stat(base)
		if err != nil {
			return "", "", err
		}
		name = "local"
		id = digest(base, fmt.Sprint(i.Size(), i.ModTime().UnixNano()))
	}
	if q.Setup != nil {
		d, err := q.Setup.digest(q)
		if err != nil {
			return "", "", err
		}
		prepared = filepath.Join(s.Dir, name+"-"+id[:16]+"-"+d[:16]+".img")
	}
	return base, prepared, nil
}

func digest(l ...string) string {
	h := sha256.New()
	for _, v := range l {
		fmt.Fprintf(h, "%d:%s", len(v), v)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Resolve downloads and prepares the image of a machine, only if they aren't
// already available, and returns the options with the path of the result. The
// options must be already validated.
func (s *Images) Resolve(ctx context.Context, q QEMU) (QEMU, error) {
	if !q.Image.remote() && q.Setup == nil {
		return q, nil
	}
	if err := os.MkdirAll(s.Dir, 0700); err != nil {
		return q, err
	}
	base, prepared, err := s.files(&q)
	if err != nil {
		return q, err
	}
	if q.Image.remote() {
		if err := s.once(ctx, base, func(tmp string) error { return s.download(ctx, &q, tmp) }); err != nil {
			return q, fmt.Errorf("image %s: %w", q.Image.Name, err)
		}
	}
	if q.Setup != nil {
		if err := s.once(ctx, prepared, func(tmp string) error { return s.prepare(ctx, &q, base, tmp) }); err != nil {
			return q, fmt.Errorf("setup of the image: %w", err)
		}
		q.Format, base = "qcow2", prepared
	}
	q.Image, q.Setup = Image{Path: base}, nil
	return q, nil
}

// Ready returns true if Resolve has nothing to download or to prepare.
func (s *Images) Ready(q *QEMU) bool {
	base, prepared, err := s.files(q)
	if err != nil {
		return false
	}
	for _, f := range []string{base, prepared} {
		if f != "" && readable(f) != nil {
			return false
		}
	}
	return true
}

// once creates a file if it doesn't exist. The other requests of the same file,
// also of other processes, wait for its end.
func (s *Images) once(ctx context.Context, file string, create func(tmp string) error) error {
	lock, err := os.OpenFile(file+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	for {
		err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	now := time.Now()
	if err := os.Chtimes(file, now, now); err == nil { // Its last use, for Prune.
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	tmp := file + ".tmp"
	defer os.Remove(tmp)
	_ = os.Remove(tmp)
	if err := create(tmp); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0400); err != nil {
		return err
	}
	return os.Rename(tmp, file)
}

func (s *Images) download(ctx context.Context, q *QEMU, tmp string) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	idle := time.AfterFunc(stalled, func() { cancel(fmt.Errorf("no data received for %s", stalled)) })
	defer idle.Stop()
	fail := func(err error) error {
		if c := context.Cause(ctx); c != nil {
			err = c
		}
		return fmt.Errorf("error on download: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, q.Image.URL, nil)
	if err != nil {
		return err
	}
	start := time.Now()
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return fail(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("error on download: the server answered %s", res.Status)
	}
	s.log("download of the image %s started: %s", q.Image.Name, size(res.ContentLength))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	body := readerFunc(func(p []byte) (int, error) {
		n, err := res.Body.Read(p)
		idle.Reset(stalled)
		return n, err
	})
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(body, maxImage+1))
	switch {
	case err != nil:
		return fail(err)
	case n > maxImage:
		return fmt.Errorf("the image is larger than %s", size(maxImage))
	}
	if sum := hex.EncodeToString(h.Sum(nil)); sum != q.Image.SHA256 {
		return fmt.Errorf("wrong checksum of the download: %s in place of %s", sum, q.Image.SHA256)
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := standalone(ctx, tmp, q.Format); err != nil {
		return err
	}
	s.log("image %s downloaded: %s in %s", q.Image.Name, size(n), time.Since(start).Round(time.Second))
	return nil
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func size(n int64) string {
	if n < 0 {
		return "unknown size"
	}
	return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
}

// standalone refuses a disk that reads other files: they would be files of the
// host visible in the machine.
func standalone(ctx context.Context, file, format string) error {
	if format == "raw" {
		return nil
	}
	out, err := exec.CommandContext(ctx, "qemu-img", "info", "-f", format, "--output=json", file).Output()
	if err != nil {
		var e *exec.ExitError
		if errors.As(err, &e) {
			err = fmt.Errorf("%w: %s", err, strings.TrimSpace(string(e.Stderr)))
		}
		return fmt.Errorf("the image isn't a valid %s: %w", format, err)
	}
	info := struct {
		Backing  string `json:"backing-filename"`
		Specific struct {
			Data map[string]any `json:"data"`
		} `json:"format-specific"`
	}{}
	if err := json.Unmarshal(out, &info); err != nil {
		return err
	}
	if info.Backing != "" || info.Specific.Data["data-file"] != nil {
		return errors.New("the image depends on another file: it can't be used")
	}
	return nil
}

// Prune removes the images not used by the machines in the last week. It must
// be called when no temporary machine exists: they read these files.
func (s *Images) Prune(l map[string]*QEMU) error {
	used := map[string]bool{}
	for _, q := range l {
		base, prepared, err := s.files(q)
		if err != nil {
			return err // Which files are used isn't known.
		}
		used[base], used[prepared] = true, true
	}
	files, err := os.ReadDir(s.Dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, f := range files {
		file := filepath.Join(s.Dir, f.Name())
		i, err := f.Info()
		if err != nil || time.Since(i.ModTime()) < keepUnused {
			continue
		}
		if i.IsDir() && strings.HasPrefix(f.Name(), setupDir) { // Of a process killed.
			_ = os.RemoveAll(file)
			continue
		}
		if !i.Mode().IsRegular() || !cached.MatchString(f.Name()) || used[strings.TrimSuffix(file, ".log")] {
			continue
		}
		if err := os.Remove(file); err != nil {
			return err
		}
		_ = os.Remove(strings.TrimSuffix(strings.TrimSuffix(file, ".tmp"), ".log") + ".lock")
		s.log("image not used removed: %s", f.Name())
	}
	return nil
}
