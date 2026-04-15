package store

import "errors"

// Sentinel errors returned by both memstore and pgstore.
var (
	ErrNotFound          = errors.New("store: not found")
	ErrConflict          = errors.New("store: conflict")
	ErrRevoked           = errors.New("store: revoked")
	ErrExpired           = errors.New("store: expired")
	ErrStale             = errors.New("store: stale")
	ErrSeeded            = errors.New("store: already seeded")
	ErrSchemaTooNew      = errors.New("store: schema version newer than binary knows")
	ErrMigrationTampered = errors.New("store: migration file hash does not match audit record")
	ErrSaltShredded      = errors.New("store: tenant salt has been shredded")
)
