package pgstore

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/aifw/aifw/internal/store"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestBindLegacyOrgAdminAuthSourceValidatesInputBeforeDatabaseAccess(t *testing.T) {
	valid := BindLegacyOrgAdminAuthSourceInput{
		TenantID:  "tenant-a",
		Source:    "native",
		Reason:    "verified ownership",
		ActorHMAC: bytes.Repeat([]byte{0x42}, 32),
	}
	tests := []struct {
		name   string
		mutate func(*BindLegacyOrgAdminAuthSourceInput)
		want   string
	}{
		{name: "tenant", mutate: func(in *BindLegacyOrgAdminAuthSourceInput) { in.TenantID = " " }, want: "tenant ID is required"},
		{name: "long tenant", mutate: func(in *BindLegacyOrgAdminAuthSourceInput) { in.TenantID = strings.Repeat("t", 256) }, want: "exceeds 255"},
		{name: "long multibyte tenant", mutate: func(in *BindLegacyOrgAdminAuthSourceInput) { in.TenantID = strings.Repeat("\u754c", 256) }, want: "exceeds 255"},
		{name: "legacy target", mutate: func(in *BindLegacyOrgAdminAuthSourceInput) { in.Source = "legacy" }, want: "must be builtin, firebase, or native"},
		{name: "unknown target", mutate: func(in *BindLegacyOrgAdminAuthSourceInput) { in.Source = "google" }, want: "must be builtin, firebase, or native"},
		{name: "reason", mutate: func(in *BindLegacyOrgAdminAuthSourceInput) { in.Reason = " " }, want: "binding reason is required"},
		{name: "long reason", mutate: func(in *BindLegacyOrgAdminAuthSourceInput) { in.Reason = strings.Repeat("r", 2001) }, want: "exceeds 2000"},
		{name: "long multibyte reason", mutate: func(in *BindLegacyOrgAdminAuthSourceInput) { in.Reason = strings.Repeat("\u754c", 2001) }, want: "exceeds 2000"},
		{name: "missing actor", mutate: func(in *BindLegacyOrgAdminAuthSourceInput) { in.ActorHMAC = nil }, want: "must be 32 bytes"},
		{name: "short actor", mutate: func(in *BindLegacyOrgAdminAuthSourceInput) { in.ActorHMAC = []byte("operator") }, want: "must be 32 bytes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := valid
			tt.mutate(&in)
			_, err := (*PG)(nil).BindLegacyOrgAdminAuthSource(context.Background(), in)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want message containing %q", err, tt.want)
			}
		})
	}
}

func TestBindLegacyOrgAdminAuthSourceAcceptsSQLCharacterBoundaries(t *testing.T) {
	tests := []BindLegacyOrgAdminAuthSourceInput{
		{
			TenantID:  " " + strings.Repeat("\u754c", 255) + " ",
			Source:    " native ",
			Reason:    "verified",
			ActorHMAC: bytes.Repeat([]byte{0x42}, 32),
		},
		{
			TenantID:  "tenant-a",
			Source:    "builtin",
			Reason:    " " + strings.Repeat("\u754c", 2000) + " ",
			ActorHMAC: bytes.Repeat([]byte{0x42}, 32),
		},
	}
	for i, in := range tests {
		_, err := (*PG)(nil).BindLegacyOrgAdminAuthSource(context.Background(), in)
		if err == nil || !strings.Contains(err.Error(), "store is unavailable") {
			t.Fatalf("boundary case %d error = %v, want post-validation store error", i, err)
		}
	}
}

func TestBindLegacyOrgAdminAuthSourceCallsSecurityDefinerFunction(t *testing.T) {
	in := BindLegacyOrgAdminAuthSourceInput{
		TenantID:  "tenant-a",
		Source:    "firebase",
		Reason:    "operator verified provider ownership",
		ActorHMAC: bytes.Repeat([]byte{0x24}, 32),
	}
	newAppID := "wcf_" + strings.Repeat("a", 43)
	querier := &authSourceBindingTestQuerier{row: authSourceBindingTestRow{appID: newAppID}}

	got, err := bindLegacyOrgAdminAuthSource(context.Background(), querier, in, newAppID)
	if err != nil {
		t.Fatal(err)
	}
	if got != newAppID {
		t.Fatalf("App ID = %q, want %q", got, newAppID)
	}
	if !strings.Contains(querier.query, "demo.bind_legacy_org_admin_auth_source") || strings.Contains(strings.ToUpper(querier.query), "UPDATE ") {
		t.Fatalf("recovery must call only the security-definer function, query=%q", querier.query)
	}
	wantArgs := []any{in.TenantID, in.Source, in.Reason, in.ActorHMAC, newAppID}
	if !reflect.DeepEqual(querier.args, wantArgs) {
		t.Fatalf("query args = %#v, want %#v", querier.args, wantArgs)
	}
}

func TestBindLegacyOrgAdminAuthSourceMapsDatabaseStates(t *testing.T) {
	in := BindLegacyOrgAdminAuthSourceInput{
		TenantID: "tenant-a", Source: "builtin", Reason: "verified",
		ActorHMAC: bytes.Repeat([]byte{0x11}, 32),
	}
	newAppID := "wcf_" + strings.Repeat("b", 43)
	tests := []struct {
		name string
		err  error
		want error
	}{
		{name: "not found", err: &pgconn.PgError{Code: orgAdminAuthSourceNotFoundSQLState}, want: store.ErrNotFound},
		{name: "already bound", err: &pgconn.PgError{Code: orgAdminAuthSourceAlreadyBoundState}, want: ErrOrgAdminAuthSourceNotLegacy},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			querier := &authSourceBindingTestQuerier{row: authSourceBindingTestRow{err: tt.err}}
			_, err := bindLegacyOrgAdminAuthSource(context.Background(), querier, in, newAppID)
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
		})
	}

	operational := errors.New("database unavailable")
	querier := &authSourceBindingTestQuerier{row: authSourceBindingTestRow{err: operational}}
	if _, err := bindLegacyOrgAdminAuthSource(context.Background(), querier, in, newAppID); !errors.Is(err, operational) {
		t.Fatalf("operational error = %v, want wrapped original", err)
	}

	querier = &authSourceBindingTestQuerier{row: authSourceBindingTestRow{appID: "wcf_unexpected"}}
	if _, err := bindLegacyOrgAdminAuthSource(context.Background(), querier, in, newAppID); err == nil || !strings.Contains(err.Error(), "unexpected App ID") {
		t.Fatalf("unexpected function result error = %v", err)
	}
}

type authSourceBindingTestQuerier struct {
	row   pgx.Row
	query string
	args  []any
}

func (q *authSourceBindingTestQuerier) QueryRow(_ context.Context, query string, args ...any) pgx.Row {
	q.query = query
	q.args = append([]any(nil), args...)
	return q.row
}

type authSourceBindingTestRow struct {
	appID string
	err   error
}

func (r authSourceBindingTestRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if len(dest) != 1 {
		return errors.New("unexpected scan destination count")
	}
	target, ok := dest[0].(*string)
	if !ok {
		return errors.New("unexpected scan destination type")
	}
	*target = r.appID
	return nil
}
