package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"sort"
	"strings"
)

// adminGroup is a directory/organization group shown on the Users & groups
// screen. SSO-synced groups originate from the identity provider (read-only);
// manual groups are created by an admin for orgs that do not use SSO.
type adminGroup struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Source       string   `json:"source"` // entra | okta | google | generic | manual
	Policy       string   `json:"policy"`
	Members      int      `json:"members"`
	MemberEmails []string `json:"member_emails,omitempty"`
	Sync         string   `json:"sync"` // synced | manual
}

type adminGroupUser struct {
	Email string `json:"email"`
}

func newGroupID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "grp-" + hex.EncodeToString(b[:])
}

func cloneAdminGroups(groups []adminGroup) []adminGroup {
	cloned := append([]adminGroup(nil), groups...)
	for i := range cloned {
		cloned[i].MemberEmails = append([]string(nil), cloned[i].MemberEmails...)
	}
	return cloned
}

func (rt *demoRuntime) organizationGroupRecord(ctx context.Context, tenantID string) (*OrgRecord, error) {
	if rt == nil || rt.orgRegistry == nil {
		return nil, nil
	}
	rec, err := rt.orgRegistry.LookupByTenant(ctx, tenantID)
	if errors.Is(err, ErrOrgNotFound) {
		return nil, nil
	}
	return rec, err
}

func seededDirectoryGroups(rec *OrgRecord) []adminGroup {
	if rec == nil {
		return nil
	}
	source := rec.SSOProvider
	if source == "" || source == "none" {
		source = "manual"
	}
	groups := make([]adminGroup, 0, len(rec.Groups))
	for _, group := range rec.Groups {
		groups = append(groups, adminGroup{
			ID: group.ID, Name: group.Name, Source: source,
			Members: group.Count, Sync: "synced",
		})
	}
	return groups
}

func (rt *demoRuntime) groupDB() *sql.DB {
	if rt == nil || rt.orgRegistry == nil {
		return nil
	}
	return rt.orgRegistry.db
}

// orgGroupsFor returns directory groups plus durable manual groups for a
// tenant. PostgreSQL is authoritative in production; the synchronized map is
// the matching local-demo fallback.
func (rt *demoRuntime) orgGroupsFor(ctx context.Context, tenantID string) ([]adminGroup, error) {
	rec, err := rt.organizationGroupRecord(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	groups := seededDirectoryGroups(rec)
	if db := rt.groupDB(); db != nil {
		rows, err := db.QueryContext(ctx, `
			SELECT group_record.id, group_record.name, group_record.policy,
			       COALESCE(member.member_email, '')
			FROM demo.manual_groups AS group_record
			LEFT JOIN demo.manual_group_members AS member
			  ON member.tenant_id = group_record.tenant_id
			 AND member.group_id = group_record.id
			WHERE group_record.tenant_id = $1
			ORDER BY lower(group_record.name), group_record.id, member.member_email`, tenantID)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		index := make(map[string]int)
		for rows.Next() {
			var id, name, policy, email string
			if err := rows.Scan(&id, &name, &policy, &email); err != nil {
				return nil, err
			}
			position, exists := index[id]
			if !exists {
				position = len(groups)
				index[id] = position
				groups = append(groups, adminGroup{ID: id, Name: name, Source: "manual", Policy: policy, Sync: "manual"})
			}
			if email != "" {
				groups[position].MemberEmails = append(groups[position].MemberEmails, email)
				groups[position].Members++
			}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
		return groups, nil
	}

	rt.orgGroupsMu.Lock()
	defer rt.orgGroupsMu.Unlock()
	if stored, ok := rt.orgGroups.Load(tenantID); ok {
		if manual, ok := stored.([]adminGroup); ok {
			return append(groups, cloneAdminGroups(manual)...), nil
		}
	}
	rt.orgGroups.Store(tenantID, []adminGroup{})
	return groups, nil
}

func (rt *demoRuntime) mutateMemoryManualGroups(tenantID string, fn func([]adminGroup) ([]adminGroup, error)) error {
	rt.orgGroupsMu.Lock()
	defer rt.orgGroupsMu.Unlock()
	stored, _ := rt.orgGroups.Load(tenantID)
	groups, _ := stored.([]adminGroup)
	next, err := fn(cloneAdminGroups(groups))
	if err != nil {
		return err
	}
	rt.orgGroups.Store(tenantID, cloneAdminGroups(next))
	return nil
}

func (rt *demoRuntime) createManualGroup(ctx context.Context, tenantID, name, policy string) error {
	group := adminGroup{ID: newGroupID(), Name: name, Source: "manual", Policy: policy, Sync: "manual"}
	if db := rt.groupDB(); db != nil {
		_, err := db.ExecContext(ctx, `INSERT INTO demo.manual_groups (tenant_id, id, name, policy) VALUES ($1, $2, $3, $4)`,
			tenantID, group.ID, group.Name, group.Policy)
		return err
	}
	return rt.mutateMemoryManualGroups(tenantID, func(groups []adminGroup) ([]adminGroup, error) {
		for _, existing := range groups {
			if strings.EqualFold(existing.Name, group.Name) {
				return nil, errors.New("manual group name already exists")
			}
		}
		return append(groups, group), nil
	})
}

func (rt *demoRuntime) updateManualGroup(ctx context.Context, tenantID, id, name, policy string) error {
	if db := rt.groupDB(); db != nil {
		result, err := db.ExecContext(ctx, `UPDATE demo.manual_groups SET name = $3, policy = $4, updated_at = now() WHERE tenant_id = $1 AND id = $2`,
			tenantID, id, name, policy)
		if err != nil {
			return err
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if updated != 1 {
			return sql.ErrNoRows
		}
		return nil
	}
	return rt.mutateMemoryManualGroups(tenantID, func(groups []adminGroup) ([]adminGroup, error) {
		found := false
		for i := range groups {
			if groups[i].ID != id && strings.EqualFold(groups[i].Name, name) {
				return nil, errors.New("manual group name already exists")
			}
			if groups[i].ID == id {
				groups[i].Name = name
				groups[i].Policy = policy
				found = true
			}
		}
		if !found {
			return nil, sql.ErrNoRows
		}
		return groups, nil
	})
}

func (rt *demoRuntime) deleteManualGroup(ctx context.Context, tenantID, id string) error {
	if db := rt.groupDB(); db != nil {
		result, err := db.ExecContext(ctx, `DELETE FROM demo.manual_groups WHERE tenant_id = $1 AND id = $2`, tenantID, id)
		if err != nil {
			return err
		}
		deleted, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if deleted != 1 {
			return sql.ErrNoRows
		}
		return nil
	}
	return rt.mutateMemoryManualGroups(tenantID, func(groups []adminGroup) ([]adminGroup, error) {
		out := groups[:0]
		found := false
		for _, group := range groups {
			if group.ID == id {
				found = true
				continue
			}
			out = append(out, group)
		}
		if !found {
			return nil, sql.ErrNoRows
		}
		return out, nil
	})
}

func (rt *demoRuntime) organizationGroupUsers(ctx context.Context, tenantID string) ([]adminGroupUser, error) {
	rec, err := rt.organizationGroupRecord(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	users := make(map[string]struct{})
	if rec != nil {
		if email := normalizeIdentityEmail(rec.AdminEmail); email != "" {
			users[email] = struct{}{}
		}
	}
	if rt.accounts != nil && rt.individualProfiles != nil {
		emails, err := rt.accounts.ListEmails(ctx)
		if err != nil {
			return nil, err
		}
		for _, email := range emails {
			membership, err := rt.individualProfiles.Membership(ctx, email, authSourceNative)
			if errors.Is(err, ErrIndividualProfileNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if membership.TenantID == tenantID {
				users[normalizeIdentityEmail(email)] = struct{}{}
			}
		}
	}
	emails := make([]string, 0, len(users))
	for email := range users {
		emails = append(emails, email)
	}
	sort.Strings(emails)
	result := make([]adminGroupUser, 0, len(emails))
	for _, email := range emails {
		result = append(result, adminGroupUser{Email: email})
	}
	return result, nil
}

func normalizeManualGroupMembers(values []string, allowed []adminGroupUser) ([]string, error) {
	allowedSet := make(map[string]struct{}, len(allowed))
	for _, user := range allowed {
		allowedSet[normalizeIdentityEmail(user.Email)] = struct{}{}
	}
	unique := make(map[string]struct{}, len(values))
	for _, raw := range values {
		email := normalizeIdentityEmail(raw)
		if email == "" {
			return nil, errors.New("every member must be a valid organization user email")
		}
		if _, ok := allowedSet[email]; !ok {
			return nil, errors.New("member is not a known user in this organization")
		}
		unique[email] = struct{}{}
	}
	if len(unique) > 500 {
		return nil, errors.New("manual groups support at most 500 members")
	}
	members := make([]string, 0, len(unique))
	for email := range unique {
		members = append(members, email)
	}
	sort.Strings(members)
	return members, nil
}

func (rt *demoRuntime) replaceManualGroupMembers(ctx context.Context, tenantID, id string, members []string) error {
	if db := rt.groupDB(); db != nil {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		var lockedID string
		if err := tx.QueryRowContext(ctx, `SELECT id FROM demo.manual_groups WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, tenantID, id).Scan(&lockedID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return sql.ErrNoRows
			}
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM demo.manual_group_members WHERE tenant_id = $1 AND group_id = $2`, tenantID, id); err != nil {
			return err
		}
		for _, email := range members {
			if _, err := tx.ExecContext(ctx, `INSERT INTO demo.manual_group_members (tenant_id, group_id, member_email) VALUES ($1, $2, $3)`, tenantID, id, email); err != nil {
				return err
			}
		}
		return tx.Commit()
	}
	return rt.mutateMemoryManualGroups(tenantID, func(groups []adminGroup) ([]adminGroup, error) {
		for i := range groups {
			if groups[i].ID == id {
				groups[i].MemberEmails = append([]string(nil), members...)
				groups[i].Members = len(members)
				return groups, nil
			}
		}
		return nil, sql.ErrNoRows
	})
}

func (s *demoServer) adminGroupsResponse(ctx context.Context, tenantID string) (map[string]any, error) {
	groups, err := s.rt.orgGroupsFor(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	users, err := s.rt.organizationGroupUsers(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	ssoManaged := false
	if rec, err := s.rt.organizationGroupRecord(ctx, tenantID); err != nil {
		return nil, err
	} else if rec != nil && rec.SSOProvider != "" && rec.SSOProvider != "none" {
		ssoManaged = true
	}
	return map[string]any{"groups": groups, "sso_managed": ssoManaged, "available_users": users}, nil
}

// handleAdminGroups exposes CRUD for org directory groups. SSO-synced groups
// are read-only; manual groups can be created, renamed, re-bound, and deleted.
func (s *demoServer) handleAdminGroups(w http.ResponseWriter, r *http.Request) {
	tenantID := strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	if tenantID == "" {
		tenantID = "meridian"
	}
	if s.rt == nil {
		http.Error(w, "runtime unavailable", http.StatusServiceUnavailable)
		return
	}
	respond := func() {
		payload, err := s.adminGroupsResponse(r.Context(), tenantID)
		if err != nil {
			http.Error(w, "group store unavailable", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, http.StatusOK, payload)
	}
	switch r.Method {
	case http.MethodGet:
		respond()
	case http.MethodPost:
		var req struct {
			Name   string `json:"name"`
			Policy string `json:"policy"`
		}
		if err := decodeRequestJSON(r, &req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		name := strings.TrimSpace(req.Name)
		if name == "" || len(name) > 80 {
			http.Error(w, "group name is required (max 80 chars)", http.StatusBadRequest)
			return
		}
		if err := s.rt.createManualGroup(r.Context(), tenantID, name, strings.TrimSpace(req.Policy)); err != nil {
			http.Error(w, "manual group could not be created", http.StatusConflict)
			return
		}
		respond()
	case http.MethodPut:
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		var req struct {
			Name   string `json:"name"`
			Policy string `json:"policy"`
		}
		if err := decodeRequestJSON(r, &req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		name := strings.TrimSpace(req.Name)
		if id == "" || name == "" || len(name) > 80 {
			http.Error(w, "id and group name are required", http.StatusBadRequest)
			return
		}
		if err := s.rt.updateManualGroup(r.Context(), tenantID, id, name, strings.TrimSpace(req.Policy)); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				http.Error(w, "manual group not found", http.StatusNotFound)
			} else {
				http.Error(w, "manual group could not be updated", http.StatusConflict)
			}
			return
		}
		respond()
	case http.MethodDelete:
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			http.Error(w, "id is required", http.StatusBadRequest)
			return
		}
		if err := s.rt.deleteManualGroup(r.Context(), tenantID, id); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				http.Error(w, "manual group not found", http.StatusNotFound)
			} else {
				http.Error(w, "manual group could not be deleted", http.StatusServiceUnavailable)
			}
			return
		}
		respond()
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *demoServer) handleAdminGroupMembers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tenantID := strings.TrimSpace(r.URL.Query().Get("tenant_id"))
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if tenantID == "" || id == "" || s.rt == nil {
		http.Error(w, "tenant_id and id are required", http.StatusBadRequest)
		return
	}
	var req struct {
		Members []string `json:"members"`
	}
	if err := decodeRequestJSON(r, &req); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	users, err := s.rt.organizationGroupUsers(r.Context(), tenantID)
	if err != nil {
		http.Error(w, "organization users unavailable", http.StatusServiceUnavailable)
		return
	}
	members, err := normalizeManualGroupMembers(req.Members, users)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.rt.replaceManualGroupMembers(r.Context(), tenantID, id, members); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "manual group not found", http.StatusNotFound)
		} else {
			http.Error(w, "manual group membership could not be saved", http.StatusServiceUnavailable)
		}
		return
	}
	payload, err := s.adminGroupsResponse(r.Context(), tenantID)
	if err != nil {
		http.Error(w, "group store unavailable", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, payload)
}
