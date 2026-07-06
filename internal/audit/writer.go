package audit

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"
)

// AuditStore is the persistence interface the writer depends on.
type AuditStore interface {
	InsertBatch(ctx context.Context, records []Record) error
	LastHash(ctx context.Context, tenant string) ([]byte, error)
}

// WriterConfig controls flush behaviour and buffer sizing.
type WriterConfig struct {
	FlushInterval time.Duration // max time between flushes (default 100ms)
	FlushSize     int           // max records per batch (default 100)
	BufferSize    int           // channel buffer (default 1024)
	Logger        *slog.Logger
}

func (c *WriterConfig) applyDefaults() {
	if c.FlushInterval <= 0 {
		c.FlushInterval = 100 * time.Millisecond
	}
	if c.FlushSize <= 0 {
		c.FlushSize = 100
	}
	if c.BufferSize <= 0 {
		c.BufferSize = 1024
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
}

// Writer receives audit records via Write(), computes hash chains, and
// batch-inserts them into the store. A single background goroutine owns
// the hash chain state, so no external locking is needed on the chain.
type Writer struct {
	store   AuditStore
	cfg     WriterConfig
	ch      chan *Record
	stop    chan struct{}
	done    chan struct{}
	dropped atomic.Uint64
	// per-tenant chain heads; only accessed from the background goroutine
	heads map[string][]byte
}

// NewWriter constructs a Writer. Call Start() before calling Write().
func NewWriter(store AuditStore, cfg WriterConfig) *Writer {
	cfg.applyDefaults()
	return &Writer{
		store: store,
		cfg:   cfg,
		ch:    make(chan *Record, cfg.BufferSize),
		stop:  make(chan struct{}),
		done:  make(chan struct{}),
		heads: make(map[string][]byte),
	}
}

// RecoverChainHead loads the last hash for a tenant from the store so
// the chain continues correctly after a restart. Call before Start().
func (w *Writer) RecoverChainHead(ctx context.Context, tenant string) error {
	h, err := w.store.LastHash(ctx, tenant)
	if err != nil {
		return err
	}
	if h != nil {
		w.heads[tenant] = h
	}
	return nil
}

// Write enqueues r for processing. Non-blocking: drops the record if the
// buffer is full and logs a warning.
func (w *Writer) Write(r *Record) {
	// Copy the record so the background goroutine (which assigns Ts/PrevHash/
	// ThisHash in computeAndInsert) never mutates memory the caller still owns.
	// Callers pass the same record by value to AuditFeed.Notify concurrently,
	// so mutating *r here would be a data race / torn audit data.
	c := *r
	select {
	case w.ch <- &c:
	default:
		w.dropped.Add(1)
		w.cfg.Logger.Warn("audit writer buffer full, dropping record", "record_id", r.ID)
	}
}

// Dropped returns the total number of records dropped due to a full buffer.
func (w *Writer) Dropped() uint64 {
	return w.dropped.Load()
}

// Start launches the background flush goroutine.
func (w *Writer) Start() {
	go w.run()
}

// Stop drains the channel, flushes remaining records, then returns.
func (w *Writer) Stop() {
	close(w.stop)
	<-w.done
}

func (w *Writer) run() {
	defer close(w.done)

	ticker := time.NewTicker(w.cfg.FlushInterval)
	defer ticker.Stop()

	var buf []*Record

	flush := func() {
		if len(buf) == 0 {
			return
		}
		w.computeAndInsert(buf)
		buf = buf[:0]
	}

	for {
		select {
		case r := <-w.ch:
			buf = append(buf, r)
			if len(buf) >= w.cfg.FlushSize {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-w.stop:
			// Drain whatever remains in the channel before flushing.
			for {
				select {
				case r := <-w.ch:
					buf = append(buf, r)
				default:
					flush()
					return
				}
			}
		}
	}
}

// computeAndInsert assigns PrevHash/ThisHash to each record in order,
// then calls store.InsertBatch. The per-tenant chain heads in w.heads are
// only updated after a successful insert; on failure they are left unchanged
// so the next attempt can re-chain from the correct head.
func (w *Writer) computeAndInsert(records []*Record) {
	// Build hashes using a local snapshot of heads so w.heads is not mutated
	// until we know the batch was persisted successfully.
	newHeads := make(map[string][]byte, len(w.heads))
	for k, v := range w.heads {
		newHeads[k] = v
	}

	out := make([]Record, 0, len(records))
	for _, r := range records {
		r.Ts = r.Ts.UTC().Truncate(time.Microsecond)
		r.ToolsRequested = nilToEmpty(r.ToolsRequested)
		r.ToolsStripped = nilToEmpty(r.ToolsStripped)
		r.DetectionRulesMatched = nilToEmpty(r.DetectionRulesMatched)
		if r.ToolCallsEmitted == nil {
			r.ToolCallsEmitted = []ToolCallEntry{}
		}
		r.PrevHash = newHeads[r.Tenant]
		h, err := r.ComputeHash()
		if err != nil {
			w.cfg.Logger.Error("audit writer: ComputeHash failed", "record_id", r.ID, "err", err)
			continue
		}
		r.ThisHash = h
		newHeads[r.Tenant] = h
		out = append(out, *r)
	}
	if len(out) == 0 {
		return
	}
	if err := w.store.InsertBatch(context.Background(), out); err != nil {
		w.cfg.Logger.Error("audit writer: InsertBatch failed", "err", err)
		return // leave w.heads unchanged; next flush will retry from the correct head
	}
	// Persist succeeded — advance the authoritative chain heads.
	for k, v := range newHeads {
		w.heads[k] = v
	}
}
