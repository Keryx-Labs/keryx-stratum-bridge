package keryxstratum

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	maxTraceRecord     = 8 << 30
	maxTraceStoreBytes = 64 << 30
	maxTraceTransfers  = 8
	traceRateFloor     = 32 << 10 // slowest transfer allowed for, in bytes per second
	tracePruneEvery    = time.Minute
	traceRecordSuffix  = ".rec"
)

var errTraceStoreFull = errors.New("trace store is full")

// traceStore keeps the trace records workers upload for their answers, so another rig can open
// their audits. A record holds the plaintext tokens of its answer: files are private to the owner.
type traceStore struct {
	dir       string
	url       string
	secret    []byte
	transfers chan struct{}
	mu        sync.Mutex
	reserved  int64
	pruned    time.Time
}

func newTraceStore(dir, url string) (*traceStore, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "url.key")
	secret, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		secret = make([]byte, 32)
		if _, err = rand.Read(secret); err != nil {
			return nil, err
		}
		err = os.WriteFile(path, secret, 0600)
	}
	if err != nil {
		return nil, err
	}
	if len(secret) != 32 {
		return nil, fmt.Errorf("invalid trace store key")
	}
	return &traceStore{dir: dir, url: strings.TrimRight(url, "/"), secret: secret, transfers: make(chan struct{}, maxTraceTransfers)}, nil
}

func validTraceID(id string) bool {
	return len(id) == 64 && isHex(id) && strings.ToLower(id) == id
}

func (s *traceStore) token(worker, id string) string {
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(worker + "/" + id))
	return hex.EncodeToString(mac.Sum(nil))
}

// uploadURL is the address `worker` posts the record of `id` under; the miner appends the ID.
func (s *traceStore) uploadURL(worker, id string) string {
	return s.url + "/" + worker + "/" + s.token(worker, id)
}

// recordURL is the address `worker` reads the record of `id` from.
func (s *traceStore) recordURL(worker, id string) string {
	return s.uploadURL(worker, id) + "/" + id
}

func (s *traceStore) path(id string) string { return filepath.Join(s.dir, id+traceRecordSuffix) }

func (s *traceStore) has(id string) bool {
	if s == nil || !validTraceID(id) {
		return false
	}
	info, err := os.Stat(s.path(id))
	return err == nil && info.Mode().IsRegular()
}

func (s *traceStore) used() int64 {
	entries, _ := os.ReadDir(s.dir)
	var total int64
	for _, e := range entries {
		if info, err := e.Info(); err == nil && strings.HasSuffix(e.Name(), traceRecordSuffix) {
			total += info.Size()
		}
	}
	return total
}

// save writes the record of `id` (`size` bytes) once it is complete and names `id` and `model`.
func (s *traceStore) save(id, model string, size int64, body io.Reader) error {
	s.mu.Lock()
	if s.used()+s.reserved+size > maxTraceStoreBytes {
		s.mu.Unlock()
		return errTraceStoreFull
	}
	s.reserved += size
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.reserved -= size; s.mu.Unlock() }()

	head := make([]byte, traceHeadLen)
	if _, err := io.ReadFull(body, head); err != nil {
		return fmt.Errorf("incomplete trace record")
	}
	if err := checkTraceHead(head, id, model); err != nil {
		return err
	}
	f, err := os.CreateTemp(s.dir, "upload-*.tmp") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	n, err := io.Copy(f, io.MultiReader(bytes.NewReader(head), body))
	if err == nil && n != size {
		err = fmt.Errorf("incomplete trace record")
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), s.path(id))
}

// Record layout: magic, header length (u32), then engine ABI (u32), patch set, model, tier (u8)
// and request hash.
const traceHeadLen = 12 + 4 + 32 + 32 + 1 + 32

func checkTraceHead(head []byte, id, model string) error {
	if len(head) != traceHeadLen || string(head[:8]) != "KRXREC01" {
		return fmt.Errorf("not a trace record")
	}
	if hex.EncodeToString(head[48:80]) != strings.ToLower(model) || hex.EncodeToString(head[81:113]) != id {
		return fmt.Errorf("trace record of another answer")
	}
	return nil
}

// prune drops the records whose request is no longer kept, and abandoned uploads.
func (s *traceStore) prune(kept func(id string) bool) {
	if s == nil || time.Since(s.pruned) < tracePruneEvery {
		return
	}
	s.pruned = time.Now()
	entries, _ := os.ReadDir(s.dir)
	for _, e := range entries {
		id, record := strings.CutSuffix(e.Name(), traceRecordSuffix)
		stale := record && !kept(id)
		if !record && strings.HasSuffix(e.Name(), ".tmp") {
			info, err := e.Info()
			stale = err == nil && time.Since(info.ModTime()) > time.Hour
		}
		if stale {
			os.Remove(filepath.Join(s.dir, e.Name()))
		}
	}
}

// traceHandler serves `/{worker}/{token}/{id}`: the worker whose answer was kept posts its record,
// and a worker asked to open the audit in its place reads it.
func (s *serviceRelay) traceHandler(rw http.ResponseWriter, r *http.Request) {
	store := s.traces
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if n := len(parts); n > 3 {
		parts = parts[n-3:] // trace_url may carry a path prefix
	}
	if len(parts) != 3 || !workerNamePattern.MatchString(parts[0]) || !validTraceID(parts[2]) ||
		subtle.ConstantTimeCompare([]byte(parts[1]), []byte(store.token(parts[0], parts[2]))) != 1 {
		http.Error(rw, "forbidden", http.StatusForbidden)
		return
	}
	worker, id := parts[0], parts[2]
	s.mu.Lock()
	t := s.state.Tasks[id]
	var model string
	owner, helper := false, false
	if t != nil {
		model, owner, helper = t.Model, t.ResponseID != "" && t.Owner == worker, s.helpers[id+"#"+worker]
	}
	s.mu.Unlock()
	allowed := (r.Method == http.MethodPost && owner) || (r.Method == http.MethodGet && helper)
	if !allowed {
		http.Error(rw, "forbidden", http.StatusForbidden)
		return
	}
	select {
	case store.transfers <- struct{}{}:
		defer func() { <-store.transfers }()
	default:
		http.Error(rw, "busy", http.StatusServiceUnavailable)
		return
	}
	control := http.NewResponseController(rw)
	allow := func(size int64) time.Time {
		return time.Now().Add(5*time.Minute + time.Duration(size/traceRateFloor)*time.Second)
	}
	rw.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet {
		f, err := os.Open(store.path(id))
		if err != nil {
			http.Error(rw, "no record", http.StatusNotFound)
			return
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			http.Error(rw, "no record", http.StatusNotFound)
			return
		}
		control.SetWriteDeadline(allow(info.Size())) //nolint:errcheck
		rw.Header().Set("Content-Type", "application/octet-stream")
		rw.Header().Set("Content-Length", fmt.Sprint(info.Size()))
		io.Copy(rw, f) //nolint:errcheck
		return
	}
	if r.ContentLength < traceHeadLen || r.ContentLength > maxTraceRecord {
		http.Error(rw, "invalid record size", http.StatusRequestEntityTooLarge)
		return
	}
	deadline := allow(r.ContentLength)
	control.SetReadDeadline(deadline)                   //nolint:errcheck
	control.SetWriteDeadline(deadline.Add(time.Minute)) //nolint:errcheck
	err := store.save(id, model, r.ContentLength, http.MaxBytesReader(rw, r.Body, maxTraceRecord))
	switch {
	case errors.Is(err, errTraceStoreFull):
		s.warnTrace("trace store is full; record not kept", id, worker, err)
		http.Error(rw, "store full", http.StatusInsufficientStorage)
	case err != nil:
		s.warnTrace("trace record refused", id, worker, err)
		http.Error(rw, "invalid record", http.StatusBadRequest)
	default:
		s.info("trace record kept", "request", id, "worker", worker, "bytes", r.ContentLength)
		rw.WriteHeader(http.StatusCreated)
	}
}

func (s *serviceRelay) warnTrace(msg, id, worker string, err error) {
	if s.api != nil && s.api.logger != nil {
		s.api.logger.Warnw(msg, "request", id, "worker", worker, "error", err)
	}
}
