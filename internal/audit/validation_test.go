package audit

import (
	"errors"
	"testing"
)

func TestValidateRecord(t *testing.T) {
	valid := &Record{ID: "record", Tenant: "tenant", IdentityHMAC: make([]byte, 32)}
	if err := ValidateRecord(valid); err != nil {
		t.Fatalf("valid record rejected: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(*Record)
	}{
		{name: "missing id", mutate: func(r *Record) { r.ID = " " }},
		{name: "missing tenant", mutate: func(r *Record) { r.Tenant = "" }},
		{name: "missing identity hmac", mutate: func(r *Record) { r.IdentityHMAC = nil }},
		{name: "short identity hmac", mutate: func(r *Record) { r.IdentityHMAC = make([]byte, 31) }},
		{name: "short source ip hmac", mutate: func(r *Record) { r.SourceIPHMAC = make([]byte, 31) }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			record := *valid
			tt.mutate(&record)
			if err := ValidateRecord(&record); !errors.Is(err, ErrInvalidRecord) {
				t.Fatalf("ValidateRecord error = %v, want ErrInvalidRecord", err)
			}
		})
	}
}
