package audit

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

// ErrWriterStopped means the writer no longer accepts new audit records.
var ErrWriterStopped = errors.New("audit writer stopped")

// AuditStore is the persistence interface the writer depends on.
type AuditStore interface {
	InsertBatch(ctx context.Context, records []Record) error
	LastHash(ctx context.Context, tenant string) ([]byte, error)
}

// canonicalAuditStore is implemented by stores that serialize and recompute
// chain links at commit time. The writer uses the returned rows for live-feed
// publication so subscribers never see hashes that differ from durable state.
type canonicalAuditStore interface {
	insertCanonicalBatch(ctx context.Context, records []Record) (canonicalBatchResult, error)
}

type canonicalBatchResult struct {
	inserted []Record
	heads    map[string][]byte
}

// WriterConfig controls flush behaviour and buffer sizing.
type WriterConfig struct {
	FlushInterval   time.Duration // max time between flushes (default 100ms)
	FlushSize       int           // max records per batch (default 100)
	BufferSize      int           // channel buffer (default 1024)
	EnqueueTimeout  time.Duration // bounded backpressure for Write (default 1s)
	ShutdownTimeout time.Duration // final persistence deadline (default 5s)
	Logger          *slog.Logger
	OnPersist       func(Record) // optional callback after durable insertion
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
	if c.EnqueueTimeout <= 0 {
		c.EnqueueTimeout = time.Second
	}
	if c.ShutdownTimeout <= 0 {
		c.ShutdownTimeout = 5 * time.Second
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
}

// Writer receives audit records via Write(), computes hash chains, and
// batch-inserts them into the store. A single background goroutine owns
// the hash chain state, so no external locking is needed on the chain.
type Writer struct {
	store       AuditStore
	cfg         WriterConfig
	ch          chan *queuedRecord
	stopping    chan struct{}
	done        chan struct{}
	dropped     atomic.Uint64
	startOnce   sync.Once
	stopOnce    sync.Once
	enqueueMu   sync.Mutex
	enqueueWG   sync.WaitGroup
	stopped     bool
	shutdownCtx context.Context
	resultMu    sync.Mutex
	stopErr     error
	// per-tenant chain heads; only accessed from the background goroutine
	heads map[string][]byte
}

type queuedRecord struct {
	record *Record
	ack    chan error
}

// NewWriter constructs a Writer. Call Start() before calling Write().
func NewWriter(store AuditStore, cfg WriterConfig) *Writer {
	cfg.applyDefaults()
	return &Writer{
		store:    store,
		cfg:      cfg,
		ch:       make(chan *queuedRecord, cfg.BufferSize),
		stopping: make(chan struct{}),
		done:     make(chan struct{}),
		heads:    make(map[string][]byte),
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

// Write applies bounded backpressure while enqueueing r. Callers that need to
// handle queue failures directly should use Enqueue.
func (w *Writer) Write(r *Record) {
	ctx, cancel := context.WithTimeout(context.Background(), w.cfg.EnqueueTimeout)
	defer cancel()
	if err := w.Enqueue(ctx, r); err != nil {
		w.dropped.Add(1)
		w.cfg.Logger.Error("audit writer enqueue failed", "record_id", recordID(r), "err", err)
	}
}

// Enqueue waits until r is accepted, the context expires, or shutdown starts.
// The record is deeply copied before it crosses the goroutine boundary.
func (w *Writer) Enqueue(ctx context.Context, r *Record) error {
	return w.enqueue(ctx, r, nil)
}

// EnqueueDurable waits until r has been committed to the audit store. If ctx
// expires after admission, the record remains queued for persistence; callers
// can safely retry when they provide a stable record ID.
func (w *Writer) EnqueueDurable(ctx context.Context, r *Record) error {
	if ctx == nil {
		ctx = context.Background()
	}
	ack := make(chan error, 1)
	if err := w.enqueue(ctx, r, ack); err != nil {
		return err
	}
	select {
	case err := <-ack:
		if err != nil {
			return fmt.Errorf("audit writer durable enqueue: %w", err)
		}
		return nil
	case <-ctx.Done():
		return fmt.Errorf("audit writer durable enqueue: %w", ctx.Err())
	}
}

// EnqueueBatchDurable admits a complete batch before waiting for every record's
// persistence acknowledgement, allowing the writer to commit the records in a
// single store transaction. An error does not retract records already admitted.
func (w *Writer) EnqueueBatchDurable(ctx context.Context, records []*Record) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(records) == 0 {
		return nil
	}
	for _, record := range records {
		if err := ValidateRecord(record); err != nil {
			return fmt.Errorf("audit writer: %w", err)
		}
	}

	acks := make([]chan error, 0, len(records))
	for _, record := range records {
		ack := make(chan error, 1)
		if err := w.enqueue(ctx, record, ack); err != nil {
			return err
		}
		acks = append(acks, ack)
	}
	for _, ack := range acks {
		select {
		case err := <-ack:
			if err != nil {
				return fmt.Errorf("audit writer durable batch: %w", err)
			}
		case <-ctx.Done():
			return fmt.Errorf("audit writer durable batch: %w", ctx.Err())
		}
	}
	return nil
}

func (w *Writer) enqueue(ctx context.Context, r *Record, ack chan error) error {
	if err := ValidateRecord(r); err != nil {
		return fmt.Errorf("audit writer: %w", err)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	w.enqueueMu.Lock()
	if w.stopped {
		w.enqueueMu.Unlock()
		return ErrWriterStopped
	}
	w.enqueueWG.Add(1)
	w.enqueueMu.Unlock()
	defer w.enqueueWG.Done()

	item := &queuedRecord{record: cloneRecord(r), ack: ack}
	select {
	case w.ch <- item:
		return nil
	case <-w.stopping:
		return ErrWriterStopped
	case <-ctx.Done():
		return fmt.Errorf("audit writer enqueue: %w", ctx.Err())
	}
}

// Dropped returns the total number of records that could not be queued or
// persisted before shutdown.
func (w *Writer) Dropped() uint64 {
	return w.dropped.Load()
}

// Start launches the background flush goroutine.
func (w *Writer) Start() {
	w.startOnce.Do(func() { go w.run() })
}

// Stop drains the queue and retries the final batch until it is durable or the
// configured shutdown deadline expires.
func (w *Writer) Stop() error {
	ctx, cancel := context.WithTimeout(context.Background(), w.cfg.ShutdownTimeout)
	defer cancel()
	return w.StopContext(ctx)
}

// StopContext is Stop with a caller-controlled final persistence deadline.
func (w *Writer) StopContext(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	w.Start()
	w.stopOnce.Do(func() {
		w.enqueueMu.Lock()
		w.stopped = true
		w.shutdownCtx = ctx
		close(w.stopping)
		w.enqueueMu.Unlock()

		w.enqueueWG.Wait()
		close(w.ch)
	})

	select {
	case <-w.done:
		w.resultMu.Lock()
		defer w.resultMu.Unlock()
		return w.stopErr
	case <-ctx.Done():
		return fmt.Errorf("audit writer stop: %w", ctx.Err())
	}
}

func (w *Writer) run() {
	defer close(w.done)

	ticker := time.NewTicker(w.cfg.FlushInterval)
	defer ticker.Stop()

	var buf []*queuedRecord

	flush := func() bool {
		if len(buf) == 0 {
			return true
		}
		records := queuedRecords(buf)
		if err := w.computeAndInsert(context.Background(), records); err == nil {
			acknowledgeQueued(buf, nil)
			buf = buf[:0]
			return true
		} else {
			w.cfg.Logger.Error("audit writer flush failed", "records", len(buf), "err", err)
			return false
		}
	}

	retrying := false
	for {
		if retrying {
			// Do not drain the input channel while persistence is failing. Once the
			// bounded channel fills, Enqueue applies backpressure to request paths.
			select {
			case <-ticker.C:
				retrying = !flush()
			case <-w.stopping:
				w.drainAndFinalize(&buf)
				return
			}
			continue
		}
		select {
		case r, ok := <-w.ch:
			if !ok {
				w.finalize(&buf)
				return
			}
			buf = append(buf, r)
			if len(buf) >= w.cfg.FlushSize {
				retrying = !flush()
			}
		case <-ticker.C:
			retrying = !flush()
		case <-w.stopping:
			w.drainAndFinalize(&buf)
			return
		}
	}
}

func (w *Writer) drainAndFinalize(buf *[]*queuedRecord) {
	for r := range w.ch {
		*buf = append(*buf, r)
	}
	w.finalize(buf)
}

func (w *Writer) finalize(buf *[]*queuedRecord) {
	ctx := w.shutdownCtx
	if ctx == nil {
		ctx = context.Background()
	}
	for len(*buf) > 0 {
		if err := w.computeAndInsert(ctx, queuedRecords(*buf)); err == nil {
			acknowledgeQueued(*buf, nil)
			*buf = (*buf)[:0]
			return
		} else {
			w.cfg.Logger.Error("audit writer final flush failed", "records", len(*buf), "err", err)
		}
		select {
		case <-ctx.Done():
			err := fmt.Errorf("audit writer: %d records not persisted before shutdown: %w", len(*buf), ctx.Err())
			acknowledgeQueued(*buf, err)
			w.resultMu.Lock()
			w.stopErr = err
			w.resultMu.Unlock()
			w.dropped.Add(uint64(len(*buf)))
			return
		case <-time.After(w.cfg.FlushInterval):
		}
	}
}

func queuedRecords(items []*queuedRecord) []*Record {
	records := make([]*Record, len(items))
	for i := range items {
		records[i] = items[i].record
	}
	return records
}

func acknowledgeQueued(items []*queuedRecord, err error) {
	for _, item := range items {
		if item.ack != nil {
			item.ack <- err
		}
	}
}

// computeAndInsert assigns PrevHash/ThisHash to each record in order, then
// calls store.InsertBatch. The caller retains the batch on error and retries
// it without advancing the in-memory chain head.
func (w *Writer) computeAndInsert(ctx context.Context, records []*Record) error {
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
		r.HashVersion = CurrentHashVersion
		r.PrevHash = newHeads[r.Tenant]
		h, err := r.ComputeHash()
		if err != nil {
			return fmt.Errorf("audit writer: compute hash for %s: %w", r.ID, err)
		}
		r.ThisHash = h
		newHeads[r.Tenant] = h
		out = append(out, *r)
	}
	if len(out) == 0 {
		return nil
	}
	persisted := out
	if store, ok := w.store.(canonicalAuditStore); ok {
		result, err := store.insertCanonicalBatch(ctx, out)
		if err != nil {
			return fmt.Errorf("audit writer: insert batch: %w", err)
		}
		persisted = result.inserted
		newHeads = result.heads
	} else if err := w.store.InsertBatch(ctx, out); err != nil {
		return fmt.Errorf("audit writer: insert batch: %w", err)
	}
	// Persist succeeded — advance the authoritative chain heads.
	for k, v := range newHeads {
		w.heads[k] = append([]byte(nil), v...)
	}
	if w.cfg.OnPersist != nil {
		for _, r := range persisted {
			w.notifyPersisted(r)
		}
	}
	return nil
}

func (w *Writer) notifyPersisted(r Record) {
	defer func() {
		if recovered := recover(); recovered != nil {
			w.cfg.Logger.Error("audit writer OnPersist panic", "panic", recovered)
		}
	}()
	w.cfg.OnPersist(r)
}

func cloneRecord(r *Record) *Record {
	c := *r
	c.IdentityHMAC = append([]byte(nil), r.IdentityHMAC...)
	c.SourceIPHMAC = append([]byte(nil), r.SourceIPHMAC...)
	c.ToolsRequested = append([]string(nil), r.ToolsRequested...)
	c.ToolsStripped = append([]string(nil), r.ToolsStripped...)
	c.ToolCallsEmitted = append([]ToolCallEntry(nil), r.ToolCallsEmitted...)
	c.DetectionRulesMatched = append([]string(nil), r.DetectionRulesMatched...)
	c.RuleOutcomes = append([]RuleOutcome(nil), r.RuleOutcomes...)
	c.PrevHash = append([]byte(nil), r.PrevHash...)
	c.ThisHash = append([]byte(nil), r.ThisHash...)
	return &c
}

func recordID(r *Record) string {
	if r == nil {
		return ""
	}
	return r.ID
}
