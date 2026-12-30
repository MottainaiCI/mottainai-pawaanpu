/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package gateway

import (
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/MottainaiCI/mottainai-pawaanpu/internal/integration"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/permission"
	pawaanpu "github.com/MottainaiCI/mottainai-pawaanpu/pkg/client"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"

	"github.com/klauspost/compress/zstd"
)

const (
	pendingTTL  = 10 * time.Minute // To send or receive the content.
	finishedTTL = time.Hour
	copySize    = 128 << 10
	// Memory for the decompression of a body.
	maxWindow = 64 << 20
)

// transferRequest is the body of POST transfers.
type transferRequest struct {
	Direction   string `json:"direction"` // upload or fetch.
	Kind        string `json:"kind"`      // archive (default) or file.
	WorkspaceID string `json:"workspace_id"`
	Path        string `json:"path"`
	Policy      string `json:"policy"` // fail_if_exists, replace or merge.
	Mode        uint32 `json:"mode"`   // Of the file uploaded.
}

// operation is a transfer of the gateway. That of the runtime is created when
// the content arrives, because its authorization has a short duration.
type operation struct {
	transferRequest
	ID         string     `json:"id"`
	RuntimeID  string     `json:"runtime_id"`
	State      string     `json:"state"` // pending, running, completed, failed or cancelled.
	Error      string     `json:"error,omitempty"`
	TransferID string     `json:"runtime_transfer_id,omitempty"`
	WireBytes  uint64     `json:"wire_bytes"`
	ContentURL string     `json:"content_url"`
	CreatedAt  time.Time  `json:"created_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`

	user   string
	cancel context.CancelFunc
}

type transfers struct {
	mu  sync.Mutex
	max int
	ops map[string]*operation
}

func newTransfers(max int) *transfers { return &transfers{max: max, ops: map[string]*operation{}} }

func (t *transfers) expire() {
	now := time.Now()
	for id, o := range t.ops {
		if o.State == "pending" && now.Sub(o.CreatedAt) > pendingTTL ||
			o.FinishedAt != nil && now.Sub(*o.FinishedAt) > finishedTTL {
			delete(t.ops, id)
		}
	}
}

func (t *transfers) add(o *operation) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.expire()
	if len(t.ops) >= t.max {
		return &integration.HTTPError{Status: http.StatusTooManyRequests, Code: "RESOURCE_EXHAUSTED", Message: "too many transfers"}
	}
	t.ops[o.ID] = o
	return nil
}

// get returns a copy of an operation of the user.
func (t *transfers) get(user, runtime, id string) (operation, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.expire()
	if o := t.ops[id]; o != nil && o.user == user && o.RuntimeID == runtime {
		return *o, nil
	}
	return operation{}, &integration.HTTPError{Status: http.StatusNotFound, Code: "NOT_FOUND", Message: "transfer not found"}
}

func (t *transfers) update(id string, f func(o *operation)) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if o := t.ops[id]; o != nil {
		f(o)
	}
}

func transferPermission(o *transferRequest) permission.Permission {
	switch {
	case o.Kind == "file" && o.Direction == "upload":
		return permission.FilesystemWrite
	case o.Kind == "file":
		return permission.FilesystemRead
	case o.Direction == "upload":
		return permission.ArchiveUpload
	}
	return permission.ArchiveFetch
}

var policies = map[string]controlpb.DestinationPolicy{"": 0,
	"fail_if_exists": controlpb.DestinationPolicy_DESTINATION_POLICY_FAIL_IF_EXISTS,
	"replace":        controlpb.DestinationPolicy_DESTINATION_POLICY_REPLACE,
	"merge":          controlpb.DestinationPolicy_DESTINATION_POLICY_MERGE}

func (r *request) check(o *transferRequest) error {
	_, p, err := r.s.backend.Runtime(r.user, r.runtime)
	if err != nil {
		return err
	}
	if !p.Has(transferPermission(o)) {
		return integration.ErrDenied
	}
	return nil
}

func createTransfer(r *request) error {
	o := &operation{RuntimeID: r.runtime, State: "pending", CreatedAt: time.Now().UTC(), user: r.user.Name}
	if err := r.body(&o.transferRequest, false); err != nil {
		return err
	}
	if o.Kind == "" {
		o.Kind = "archive"
	}
	if o.Direction != "upload" && o.Direction != "fetch" || o.Kind != "archive" && o.Kind != "file" || o.WorkspaceID == "" {
		return integration.BadRequest("direction (upload or fetch), kind (archive or file) and workspace_id are mandatory")
	}
	if _, ok := policies[o.Policy]; !ok {
		return integration.BadRequest("invalid policy %q", o.Policy)
	}
	if o.Path == "" {
		o.Path = "."
	}
	if err := r.check(&o.transferRequest); err != nil {
		return err
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	o.ID = "gtr-" + hex.EncodeToString(b)
	o.ContentURL = prefix + "/runtimes/" + r.runtime + "/transfers/" + o.ID + "/content"
	ans := *o
	if err := r.s.transfers.add(o); err != nil {
		return err
	}
	r.location("transfers", o.ID)
	return r.json(http.StatusCreated, ans)
}

func listTransfers(r *request) error {
	if _, _, err := r.s.backend.Runtime(r.user, r.runtime); err != nil {
		return err
	}
	t := r.s.transfers
	t.mu.Lock()
	t.expire()
	ans := []operation{}
	for _, o := range t.ops {
		if o.user == r.user.Name && o.RuntimeID == r.runtime {
			ans = append(ans, *o)
		}
	}
	t.mu.Unlock()
	sort.Slice(ans, func(i, j int) bool { return ans[i].CreatedAt.Before(ans[j].CreatedAt) })
	return r.json(http.StatusOK, map[string]interface{}{"transfers": ans})
}

func getTransfer(r *request) error {
	o, err := r.s.transfers.get(r.user.Name, r.runtime, r.PathValue("id"))
	if err != nil {
		return err
	}
	return r.json(http.StatusOK, o)
}

func cancelTransfer(r *request) error {
	id := r.PathValue("id")
	if _, err := r.s.transfers.get(r.user.Name, r.runtime, id); err != nil {
		return err
	}
	r.s.transfers.update(id, func(o *operation) {
		switch o.State {
		case "pending":
			now := time.Now().UTC()
			o.State, o.FinishedAt = "cancelled", &now
		case "running":
			o.State = "cancelled"
			o.cancel()
		}
	})
	o, err := r.s.transfers.get(r.user.Name, r.runtime, id)
	if err != nil {
		return err
	}
	return r.json(http.StatusAccepted, o)
}

// run executes a transfer. The content can be sent or received only once.
func (r *request) run(direction string, f func(ctx context.Context, o operation, opts []pawaanpu.TransferOption) error) error {
	id := r.PathValue("id")
	o, err := r.s.transfers.get(r.user.Name, r.runtime, id)
	if err != nil {
		return err
	}
	if o.Direction != direction {
		return integration.BadRequest("the direction of the transfer is %s", o.Direction)
	}
	// The rules or the runtime could be changed after the creation.
	client, release, err := r.s.backend.Client(r.Context(), r.user, r.runtime, transferPermission(&o.transferRequest))
	if err != nil {
		return err
	}
	defer release()
	r.client = client
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	started := false
	r.s.transfers.update(id, func(p *operation) {
		if p.State == "pending" {
			p.State, p.cancel, started = "running", cancel, true
		}
	})
	if !started {
		return &integration.HTTPError{Status: http.StatusConflict, Code: "FAILED_PRECONDITION", Message: "transfer already started or terminated"}
	}
	err = f(ctx, o, []pawaanpu.TransferOption{
		pawaanpu.WithStarted(func(t string) { r.s.transfers.update(id, func(o *operation) { o.TransferID = t }) }),
		pawaanpu.WithProgress(func(n uint64) { r.s.transfers.update(id, func(o *operation) { o.WireBytes = n }) })})
	r.s.transfers.update(id, func(o *operation) {
		now := time.Now().UTC()
		o.FinishedAt = &now
		switch {
		case err == nil:
			o.State = "completed"
		case o.State != "cancelled":
			e, _ := integration.AsHTTPError(err)
			o.State, o.Error = "failed", e.Message
		}
	})
	return err
}

// idleReader interrupts a client that doesn't send data.
type idleReader struct {
	r io.Reader
	c *http.ResponseController
	d time.Duration
}

func (i *idleReader) Read(p []byte) (int, error) {
	_ = i.c.SetReadDeadline(time.Now().Add(i.d))
	return i.r.Read(p)
}

// idleWriter interrupts a client that doesn't read the data. The headers are
// sent with the first bytes, so an error before them has its status.
type idleWriter struct {
	w http.ResponseWriter
	c *http.ResponseController
	d time.Duration
	t string
}

func (r *request) output(contentType string) *idleWriter {
	return &idleWriter{r.w, http.NewResponseController(r.w), r.s.cfg.Limits.IdleTimeout, contentType}
}

func (i *idleWriter) headers() { i.w.Header().Set("Content-Type", i.t) }

func (i *idleWriter) Write(p []byte) (int, error) {
	i.headers()
	_ = i.c.SetWriteDeadline(time.Now().Add(i.d))
	return i.w.Write(p)
}

// input returns the content of the body, decompressed. The size of the content
// is limited by the runtime.
func (r *request) input() (io.ReadCloser, error) {
	c := http.NewResponseController(r.w)
	_ = c.EnableFullDuplex()
	src := &idleReader{r.Body, c, r.s.cfg.Limits.IdleTimeout}
	switch e := r.Header.Get("Content-Encoding"); e {
	case "", "identity":
		return io.NopCloser(src), nil
	case "gzip":
		z, err := gzip.NewReader(src)
		if err != nil {
			return nil, integration.BadRequest("invalid gzip content")
		}
		return z, nil
	case "zstd":
		z, err := zstd.NewReader(src, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(maxWindow))
		if err != nil {
			return nil, integration.BadRequest("invalid zstd content")
		}
		return z.IOReadCloser(), nil
	default:
		return nil, &integration.HTTPError{Status: http.StatusUnsupportedMediaType, Code: "INVALID_ARGUMENT",
			Message: "the Content-Encoding must be gzip, zstd or identity"}
	}
}

func uploadContent(r *request) error {
	if _, err := r.s.transfers.get(r.user.Name, r.runtime, r.PathValue("id")); err != nil {
		return err
	}
	in, err := r.input()
	if err != nil {
		return err
	}
	defer in.Close()
	err = r.run("upload", func(ctx context.Context, o operation, opts []pawaanpu.TransferOption) error {
		opts = append(opts, pawaanpu.WithPolicy(policies[o.Policy]))
		if o.Kind == "file" {
			return r.client.Files.Write(ctx, o.WorkspaceID, o.Path, in, append(opts, fileMode(o.Mode)...)...)
		}
		return r.client.Archives.UploadTar(ctx, o.WorkspaceID, in, o.Path, opts...)
	})
	if err != nil {
		return err
	}
	return getTransfer(r)
}

func fetchContent(r *request) error {
	return r.run("fetch", func(ctx context.Context, o operation, opts []pawaanpu.TransferOption) error {
		if o.Kind == "file" {
			out := r.output("application/octet-stream")
			out.headers()
			return r.client.Files.Read(ctx, o.WorkspaceID, o.Path, out, opts...)
		}
		return r.client.Archives.FetchTar(ctx, o.WorkspaceID, o.Path, r.output("application/x-tar"), opts...)
	})
}

func readFile(r *request) error {
	if r.query("path") == "" {
		return integration.BadRequest("the parameter path is mandatory")
	}
	out := r.output("application/octet-stream")
	if err := r.client.Files.Read(r.Context(), r.PathValue("id"), r.query("path"), out); err != nil {
		return err
	}
	out.headers() // For the empty files.
	return nil
}

func writeFile(r *request) error {
	if r.query("path") == "" {
		return integration.BadRequest("the parameter path is mandatory")
	}
	mode, err := r.number("mode", 0, 12)
	if err != nil {
		return err
	}
	in, err := r.input()
	if err != nil {
		return err
	}
	defer in.Close()
	policy, ok := policies[r.query("policy")]
	if !ok {
		return integration.BadRequest("invalid policy")
	}
	return done(r, r.client.Files.Write(r.Context(), r.PathValue("id"), r.query("path"), in,
		append(fileMode(uint32(mode)), pawaanpu.WithPolicy(policy))...))
}

func fileMode(mode uint32) []pawaanpu.TransferOption {
	if mode == 0 {
		return nil
	}
	return []pawaanpu.TransferOption{pawaanpu.WithFileMode(os.FileMode(mode))}
}
