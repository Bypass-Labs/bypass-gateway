package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/aifw/aifw/internal/applicationpolicy"
	"github.com/google/uuid"
)

type ruleAction string

const (
	ruleActionMonitor ruleAction = "monitor"
	ruleActionBlock   ruleAction = "block"
)

type ruleStatus string

const (
	ruleStatusDraft           ruleStatus = "draft"
	ruleStatusPendingApproval ruleStatus = "pending_approval"
	ruleStatusActive          ruleStatus = "active"
	ruleStatusDisabled        ruleStatus = "disabled"
	ruleStatusArchived        ruleStatus = "archived"
)

type ruleSource string

const (
	ruleSourceManual ruleSource = "manual"
	ruleSourceAI     ruleSource = "ai"
)

type aiInstructionRetention string

const (
	aiInstructionRetentionRedacted aiInstructionRetention = "redacted"
	aiInstructionRetentionHashOnly aiInstructionRetention = "hash_only"
)

type ruleConditions struct {
	Applications []string `json:"applications"`
	Roles        []string `json:"roles"`
	DataTypes    []string `json:"data_types"`
	Keywords     []string `json:"keywords"`
}

type ruleValidationResult struct {
	Valid     bool      `json:"valid"`
	Errors    []string  `json:"errors"`
	Warnings  []string  `json:"warnings"`
	CheckedAt time.Time `json:"checked_at"`
}

type aiRuleProvenance struct {
	ProposalID           string                 `json:"proposal_id"`
	Instruction          string                 `json:"instruction,omitempty"`
	InstructionHash      string                 `json:"instruction_hash"`
	InstructionRetention aiInstructionRetention `json:"instruction_retention"`
	InstructionTruncated bool                   `json:"instruction_truncated,omitempty"`
	Interpretation       string                 `json:"interpretation"`
	Assumptions          []string               `json:"assumptions"`
	Clarifications       []string               `json:"clarifications"`
	Generator            string                 `json:"generator"`
	Model                string                 `json:"model"`
	ProposalVersion      int                    `json:"proposal_version"`
	HumanReviewed        bool                   `json:"human_reviewed"`
	OriginalRuleHash     string                 `json:"original_rule_hash"`
}

type tenantRule struct {
	ID               string               `json:"id"`
	Version          int64                `json:"version"`
	Name             string               `json:"name"`
	Description      string               `json:"description"`
	Source           ruleSource           `json:"source"`
	Status           ruleStatus           `json:"status"`
	ConfiguredAction ruleAction           `json:"configured_action"`
	Priority         int                  `json:"priority,omitempty"`
	Severity         string               `json:"severity"`
	Conditions       ruleConditions       `json:"conditions"`
	Exceptions       ruleConditions       `json:"exceptions"`
	Owner            string               `json:"owner"`
	ApprovalRequired bool                 `json:"approval_required"`
	Validation       ruleValidationResult `json:"validation"`
	AI               *aiRuleProvenance    `json:"ai,omitempty"`
	CreatedAt        time.Time            `json:"created_at"`
	UpdatedAt        time.Time            `json:"updated_at"`
}

type managedRuleControl struct {
	ConfiguredAction ruleAction `json:"configured_action"`
	Status           ruleStatus `json:"status"`
	Priority         int        `json:"priority,omitempty"`
	Version          int64      `json:"version"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

type tenantPolicyDocument struct {
	SchemaVersion          int                                 `json:"schema_version"`
	ApplicationMode        applicationpolicy.Mode              `json:"application_mode"`
	ApplicationIntents     map[string]applicationpolicy.Intent `json:"application_intents"`
	RuleActionOverride     ruleAction                          `json:"rule_action_override,omitempty"`
	AIInstructionRetention aiInstructionRetention              `json:"ai_instruction_retention"`
	ManagedRules           map[string]managedRuleControl       `json:"managed_rules"`
	Rules                  []tenantRule                        `json:"rules"`
}

type tenantPolicySnapshot struct {
	TenantID  string               `json:"tenant_id"`
	Revision  int64                `json:"revision"`
	Version   string               `json:"version"`
	Document  tenantPolicyDocument `json:"document"`
	UpdatedAt time.Time            `json:"updated_at"`
}

type policyVersionEvent struct {
	TenantID      string               `json:"tenant_id"`
	Revision      int64                `json:"revision"`
	Version       string               `json:"version"`
	ParentVersion string               `json:"parent_version,omitempty"`
	Document      tenantPolicyDocument `json:"document,omitempty"`
	Action        string               `json:"action"`
	SourceScreen  string               `json:"source_screen"`
	Target        string               `json:"target"`
	ActorID       string               `json:"actor_id"`
	Summary       string               `json:"summary"`
	Details       map[string]any       `json:"details"`
	CorrelationID string               `json:"correlation_id"`
	CreatedAt     time.Time            `json:"created_at"`
}

type policyMutation struct {
	ExpectedRevision int64
	IdempotencyKey   string
	RequestHash      [sha256.Size]byte
	Action           string
	SourceScreen     string
	Target           string
	ActorHMAC        []byte
	Summary          string
	Details          map[string]any
	CorrelationID    string
}

var (
	errPolicyRevisionRequired       = errors.New("expected policy revision is required")
	errPolicyIdempotencyKeyRequired = errors.New("Idempotency-Key header is required")
	errPolicyRevisionConflict       = errors.New("policy revision conflict")
	errPolicyIdempotencyConflict    = errors.New("idempotency key was reused for a different request")
	errPolicyVersionNotFound        = errors.New("policy version not found")
	errInvalidPolicyMutation        = errors.New("invalid policy mutation")
	errPolicyCommitUnknown          = errors.New("policy publication commit outcome is unknown")
)

type policyRevisionConflictError struct {
	Expected int64
	Current  int64
}

func (e *policyRevisionConflictError) Error() string {
	return fmt.Sprintf("%v: expected %d, current %d", errPolicyRevisionConflict, e.Expected, e.Current)
}

func (e *policyRevisionConflictError) Unwrap() error { return errPolicyRevisionConflict }

type policyIdempotencyRecord struct {
	Hash     [sha256.Size]byte
	Revision int64
}

type PolicyLifecycleStore struct {
	db *sql.DB

	// semanticMu serializes policy publication with mutations that can change
	// the meaning of application and role identities. PostgreSQL deployments
	// also take the matching advisory lock so separate server processes agree.
	semanticMu sync.RWMutex
	toolsStore *ToolsStore
	roleMgr    *roleManager

	mu          sync.RWMutex
	heads       map[string]tenantPolicySnapshot
	history     map[string][]policyVersionEvent
	idempotency map[string]map[string]policyIdempotencyRecord
}

func NewPolicyLifecycleStore() *PolicyLifecycleStore {
	return &PolicyLifecycleStore{
		heads:       make(map[string]tenantPolicySnapshot),
		history:     make(map[string][]policyVersionEvent),
		idempotency: make(map[string]map[string]policyIdempotencyRecord),
	}
}

func NewPGPolicyLifecycleStore(db *sql.DB) *PolicyLifecycleStore {
	store := NewPolicyLifecycleStore()
	store.db = db
	return store
}

// BindReferenceCatalogs enables commit-time validation of application and role
// references. It is safe to call while the server is running, although normal
// wiring binds the catalogs before any request is served.
func (s *PolicyLifecycleStore) BindReferenceCatalogs(tools *ToolsStore, roles *roleManager) {
	if s == nil {
		return
	}
	s.semanticMu.Lock()
	s.toolsStore = tools
	s.roleMgr = roles
	s.semanticMu.Unlock()
}

func defaultTenantPolicyDocument() tenantPolicyDocument {
	return tenantPolicyDocument{
		SchemaVersion:          1,
		ApplicationMode:        applicationpolicy.ModeMonitor,
		ApplicationIntents:     map[string]applicationpolicy.Intent{},
		AIInstructionRetention: aiInstructionRetentionRedacted,
		ManagedRules:           map[string]managedRuleControl{},
		Rules:                  []tenantRule{},
	}
}

func normalizePolicyTenant(raw string) (string, error) {
	tenantID := strings.ToLower(strings.TrimSpace(raw))
	if tenantID == "" || len(tenantID) > 128 || hasUnicodeControl(tenantID) {
		return "", fmt.Errorf("%w: invalid tenant", errInvalidPolicyMutation)
	}
	return tenantID, nil
}

func validRuleAction(action ruleAction) bool {
	return action == ruleActionMonitor || action == ruleActionBlock
}

func validRuleStatus(status ruleStatus) bool {
	switch status {
	case ruleStatusDraft, ruleStatusPendingApproval, ruleStatusActive, ruleStatusDisabled, ruleStatusArchived:
		return true
	default:
		return false
	}
}

func validAIInstructionRetention(mode aiInstructionRetention) bool {
	return mode == aiInstructionRetentionRedacted || mode == aiInstructionRetentionHashOnly
}

func validateTenantPolicyDocument(document tenantPolicyDocument) (tenantPolicyDocument, error) {
	if document.SchemaVersion != 1 {
		return tenantPolicyDocument{}, fmt.Errorf("%w: unsupported document schema", errInvalidPolicyMutation)
	}
	if !applicationpolicy.ValidMode(document.ApplicationMode) {
		return tenantPolicyDocument{}, fmt.Errorf("%w: unsupported application mode", errInvalidPolicyMutation)
	}
	if document.RuleActionOverride != "" && !validRuleAction(document.RuleActionOverride) {
		return tenantPolicyDocument{}, fmt.Errorf("%w: unsupported rule override", errInvalidPolicyMutation)
	}
	// Policy documents created before instruction retention became configurable
	// inherit the privacy-preserving redacted mode when they are loaded.
	if document.AIInstructionRetention == "" {
		document.AIInstructionRetention = aiInstructionRetentionRedacted
	}
	if !validAIInstructionRetention(document.AIInstructionRetention) {
		return tenantPolicyDocument{}, fmt.Errorf("%w: unsupported AI instruction retention mode", errInvalidPolicyMutation)
	}
	if len(document.ApplicationIntents) > 4096 || len(document.ManagedRules) > 4096 || len(document.Rules) > 1000 {
		return tenantPolicyDocument{}, fmt.Errorf("%w: policy exceeds supported limits", errInvalidPolicyMutation)
	}
	if document.ApplicationIntents == nil {
		document.ApplicationIntents = map[string]applicationpolicy.Intent{}
	}
	for id, intent := range document.ApplicationIntents {
		if !validPolicyIdentifier(id, 128) || !applicationpolicy.ValidIntent(intent) || intent == applicationpolicy.IntentInherit {
			return tenantPolicyDocument{}, fmt.Errorf("%w: invalid application intent", errInvalidPolicyMutation)
		}
		if document.ApplicationMode == applicationpolicy.ModeAllowlist && intent == applicationpolicy.IntentBlock ||
			document.ApplicationMode == applicationpolicy.ModeDenylist && intent == applicationpolicy.IntentAllow {
			return tenantPolicyDocument{}, fmt.Errorf("%w: application intent is incompatible with the active mode", errInvalidPolicyMutation)
		}
	}
	if document.ManagedRules == nil {
		document.ManagedRules = map[string]managedRuleControl{}
	}
	for id, control := range document.ManagedRules {
		if !validPolicyIdentifier(id, 128) || !validRuleAction(control.ConfiguredAction) ||
			(control.Status != ruleStatusActive && control.Status != ruleStatusDisabled) || control.Version < 1 || control.UpdatedAt.IsZero() {
			return tenantPolicyDocument{}, fmt.Errorf("%w: invalid managed rule control", errInvalidPolicyMutation)
		}
	}
	if document.Rules == nil {
		document.Rules = []tenantRule{}
	}
	seen := make(map[string]struct{}, len(document.Rules))
	for i := range document.Rules {
		rule, err := normalizeTenantRule(document.Rules[i])
		if err != nil {
			return tenantPolicyDocument{}, err
		}
		if _, duplicate := seen[rule.ID]; duplicate {
			return tenantPolicyDocument{}, fmt.Errorf("%w: duplicate rule id", errInvalidPolicyMutation)
		}
		seen[rule.ID] = struct{}{}
		document.Rules[i] = rule
	}
	sort.Slice(document.Rules, func(i, j int) bool { return document.Rules[i].ID < document.Rules[j].ID })
	return document, nil
}

func normalizeTenantRule(rule tenantRule) (tenantRule, error) {
	rule.ID = strings.TrimSpace(rule.ID)
	rule.Name = strings.Join(strings.Fields(rule.Name), " ")
	rule.Description = strings.TrimSpace(rule.Description)
	rule.Owner = strings.TrimSpace(rule.Owner)
	if !validPolicyIdentifier(rule.ID, 128) || rule.Version < 1 || rule.Name == "" || len([]rune(rule.Name)) > 128 ||
		hasUnicodeControl(rule.Name) || len([]rune(rule.Description)) > 2000 || hasUnicodeControl(rule.Description) ||
		len(rule.Owner) > 64 || hasUnicodeControl(rule.Owner) {
		return tenantRule{}, fmt.Errorf("%w: invalid rule identity", errInvalidPolicyMutation)
	}
	if rule.Source != ruleSourceManual && rule.Source != ruleSourceAI {
		return tenantRule{}, fmt.Errorf("%w: unsupported rule source", errInvalidPolicyMutation)
	}
	if !validRuleStatus(rule.Status) || !validRuleAction(rule.ConfiguredAction) {
		return tenantRule{}, fmt.Errorf("%w: invalid rule state", errInvalidPolicyMutation)
	}
	switch rule.Severity {
	case "low", "medium", "high", "critical":
	default:
		return tenantRule{}, fmt.Errorf("%w: unsupported severity", errInvalidPolicyMutation)
	}
	var err error
	if rule.Conditions, err = normalizeRuleConditions(rule.Conditions); err != nil {
		return tenantRule{}, err
	}
	if rule.Exceptions, err = normalizeRuleConditions(rule.Exceptions); err != nil {
		return tenantRule{}, err
	}
	if rule.CreatedAt.IsZero() || rule.UpdatedAt.IsZero() || rule.UpdatedAt.Before(rule.CreatedAt) {
		return tenantRule{}, fmt.Errorf("%w: invalid rule timestamps", errInvalidPolicyMutation)
	}
	rule.Validation.Errors = nonNilStrings(rule.Validation.Errors)
	rule.Validation.Warnings = nonNilStrings(rule.Validation.Warnings)
	if len(rule.Validation.Errors) > 32 || len(rule.Validation.Warnings) > 32 {
		return tenantRule{}, fmt.Errorf("%w: invalid validation result", errInvalidPolicyMutation)
	}
	if rule.Status == ruleStatusActive && (!rule.Validation.Valid || len(rule.Validation.Errors) > 0 || rule.Validation.CheckedAt.IsZero()) {
		return tenantRule{}, fmt.Errorf("%w: active rule has not passed validation", errInvalidPolicyMutation)
	}
	if rule.Status == ruleStatusPendingApproval && !rule.ApprovalRequired {
		return tenantRule{}, fmt.Errorf("%w: rule does not require approval", errInvalidPolicyMutation)
	}
	if rule.AI != nil {
		if rule.AI.InstructionRetention == "" {
			if rule.AI.Instruction == "" {
				rule.AI.InstructionRetention = aiInstructionRetentionHashOnly
			} else {
				rule.AI.InstructionRetention = aiInstructionRetentionRedacted
			}
		}
		if rule.Source != ruleSourceAI || !validPolicyIdentifier(rule.AI.ProposalID, 128) || rule.AI.ProposalVersion < 1 ||
			len(rule.AI.Instruction) > 4000 || len(rule.AI.Interpretation) > 4000 ||
			len(rule.AI.Assumptions) > 32 || len(rule.AI.Clarifications) > 32 ||
			strings.TrimSpace(rule.AI.Generator) == "" || len(rule.AI.Generator) > 128 || hasUnicodeControl(rule.AI.Generator) ||
			len(rule.AI.Model) > 128 || hasUnicodeControl(rule.AI.Model) ||
			!validSHA256Hex(rule.AI.InstructionHash) || !validSHA256Hex(rule.AI.OriginalRuleHash) {
			return tenantRule{}, fmt.Errorf("%w: invalid AI proposal provenance", errInvalidPolicyMutation)
		}
		if !validAIInstructionRetention(rule.AI.InstructionRetention) ||
			(rule.AI.InstructionRetention == aiInstructionRetentionHashOnly && rule.AI.Instruction != "") ||
			hasUnicodeControl(rule.AI.Instruction) || !policyAuthoringTextIsSafe(rule.AI.Instruction) {
			return tenantRule{}, fmt.Errorf("%w: invalid AI instruction retention provenance", errInvalidPolicyMutation)
		}
	}
	return rule, nil
}

func validSHA256Hex(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size
}

func normalizeRuleConditions(in ruleConditions) (ruleConditions, error) {
	var err error
	out := ruleConditions{}
	if out.Applications, err = normalizeConditionValues(in.Applications, 128, 128); err != nil {
		return ruleConditions{}, err
	}
	if out.Roles, err = normalizeConditionValues(in.Roles, 128, 128); err != nil {
		return ruleConditions{}, err
	}
	if out.DataTypes, err = normalizeConditionValues(in.DataTypes, 16, 64); err != nil {
		return ruleConditions{}, err
	}
	for _, dataType := range out.DataTypes {
		switch dataType {
		case "api_key", "ssn", "credit_card", "prompt_injection":
		default:
			return ruleConditions{}, fmt.Errorf("%w: unsupported data type %q", errInvalidPolicyMutation, dataType)
		}
	}
	if out.Keywords, err = normalizeConditionValues(in.Keywords, 20, 128); err != nil {
		return ruleConditions{}, err
	}
	for _, keyword := range out.Keywords {
		if len([]rune(keyword)) < 2 {
			return ruleConditions{}, fmt.Errorf("%w: keyword is too short", errInvalidPolicyMutation)
		}
		if policyAPIKeyPattern.MatchString(keyword) || policySSNPattern.MatchString(keyword) || policyCardPattern.MatchString(keyword) {
			return ruleConditions{}, fmt.Errorf("%w: keywords cannot contain credentials or regulated identifiers", errInvalidPolicyMutation)
		}
	}
	return out, nil
}

func normalizeConditionValues(values []string, maxItems, maxRunes int) ([]string, error) {
	if len(values) > maxItems {
		return nil, fmt.Errorf("%w: too many condition values", errInvalidPolicyMutation)
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.ToLower(strings.Join(strings.Fields(value), " "))
		if value == "" || len([]rune(value)) > maxRunes || hasUnicodeControl(value) {
			return nil, fmt.Errorf("%w: invalid condition value", errInvalidPolicyMutation)
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out, nil
}

func validPolicyIdentifier(value string, max int) bool {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > max || hasUnicodeControl(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' || r == '.' || r == ':' {
			continue
		}
		return false
	}
	return true
}

func hasUnicodeControl(value string) bool {
	for _, r := range value {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func policyVersion(revision int64, document tenantPolicyDocument) (string, []byte, error) {
	raw, err := json.Marshal(document)
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(raw)
	return fmt.Sprintf("pv_%d_%x", revision, sum[:8]), raw, nil
}

func cloneTenantPolicyDocument(document tenantPolicyDocument) (tenantPolicyDocument, error) {
	raw, err := json.Marshal(document)
	if err != nil {
		return tenantPolicyDocument{}, err
	}
	var cloned tenantPolicyDocument
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cloned); err != nil {
		return tenantPolicyDocument{}, err
	}
	return cloned, nil
}

func systemPolicyActor() []byte {
	sum := sha256.Sum256([]byte("aifw-policy-system"))
	return sum[:]
}

func actorAuditID(actor []byte) string {
	if len(actor) != sha256.Size {
		return "unknown"
	}
	return "actor_" + hex.EncodeToString(actor[:6])
}

func (s *PolicyLifecycleStore) Snapshot(ctx context.Context, rawTenant string) (tenantPolicySnapshot, error) {
	tenantID, err := normalizePolicyTenant(rawTenant)
	if err != nil {
		return tenantPolicySnapshot{}, err
	}
	if s.db != nil {
		if err := s.ensurePG(ctx, tenantID); err != nil {
			return tenantPolicySnapshot{}, err
		}
		return s.snapshotPG(ctx, tenantID)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ensureMemoryLocked(tenantID)
}

func (s *PolicyLifecycleStore) ensureMemoryLocked(tenantID string) (tenantPolicySnapshot, error) {
	if snapshot, ok := s.heads[tenantID]; ok {
		return clonePolicySnapshot(snapshot)
	}
	now := time.Now().UTC()
	document := defaultTenantPolicyDocument()
	version, _, err := policyVersion(1, document)
	if err != nil {
		return tenantPolicySnapshot{}, err
	}
	snapshot := tenantPolicySnapshot{TenantID: tenantID, Revision: 1, Version: version, Document: document, UpdatedAt: now}
	event := policyVersionEvent{
		TenantID: tenantID, Revision: 1, Version: version, Document: document,
		Action: "policy.initialize", SourceScreen: "system", Target: "tenant_policy",
		ActorID: actorAuditID(systemPolicyActor()), Summary: "Initialized tenant policy in monitor-only mode.",
		Details: map[string]any{}, CorrelationID: uuid.NewString(), CreatedAt: now,
	}
	s.heads[tenantID] = snapshot
	s.history[tenantID] = []policyVersionEvent{event}
	return clonePolicySnapshot(snapshot)
}

func (s *PolicyLifecycleStore) ensurePG(ctx context.Context, tenantID string) error {
	document := defaultTenantPolicyDocument()
	version, raw, err := policyVersion(1, document)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("initialize policy: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	correlationID := uuid.NewString()
	result, err := tx.ExecContext(ctx, `INSERT INTO demo.policy_versions
		(tenant_id, revision, version, parent_version, document, action, source_screen, target,
		 actor_hmac, summary, details, correlation_id, created_at)
		VALUES ($1, 1, $2, NULL, $3::jsonb, 'policy.initialize', 'system', 'tenant_policy',
		 $4, 'Initialized tenant policy in monitor-only mode.', '{}'::jsonb, $5, now())
		ON CONFLICT (tenant_id, revision) DO NOTHING`, tenantID, version, raw, systemPolicyActor(), correlationID)
	if err != nil {
		return fmt.Errorf("initialize policy version: %w", err)
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("initialize policy result: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO demo.policy_heads
		(tenant_id, revision, version, document, updated_at)
		VALUES ($1, 1, $2, $3::jsonb, now())
		ON CONFLICT (tenant_id) DO NOTHING`, tenantID, version, raw); err != nil {
		return fmt.Errorf("initialize policy head: %w", err)
	}
	if inserted == 1 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO audit_admin
			(tenant_id, actor_hmac, action, target, reason, version_from, version_to, outcome)
			VALUES ($1, $2, 'policy.initialize', 'tenant_policy',
			'Initialized tenant policy in monitor-only mode.', NULL, $3, 'ok')`, tenantID, systemPolicyActor(), version); err != nil {
			return fmt.Errorf("initialize policy audit: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("initialize policy commit: %w", err)
	}
	return nil
}

func (s *PolicyLifecycleStore) snapshotPG(ctx context.Context, tenantID string) (tenantPolicySnapshot, error) {
	var snapshot tenantPolicySnapshot
	var raw []byte
	snapshot.TenantID = tenantID
	if err := s.db.QueryRowContext(ctx, `SELECT revision, version, document, updated_at
		FROM demo.policy_heads WHERE tenant_id = $1`, tenantID).
		Scan(&snapshot.Revision, &snapshot.Version, &raw, &snapshot.UpdatedAt); err != nil {
		return tenantPolicySnapshot{}, fmt.Errorf("load policy head: %w", err)
	}
	if err := json.Unmarshal(raw, &snapshot.Document); err != nil {
		return tenantPolicySnapshot{}, fmt.Errorf("decode policy head: %w", err)
	}
	document, err := validateTenantPolicyDocument(snapshot.Document)
	if err != nil {
		return tenantPolicySnapshot{}, fmt.Errorf("validate stored policy: %w", err)
	}
	snapshot.Document = document
	return snapshot, nil
}

func validatePolicyMutation(mutation policyMutation) error {
	if mutation.ExpectedRevision < 1 {
		return errPolicyRevisionRequired
	}
	if len(mutation.IdempotencyKey) < 8 || len(mutation.IdempotencyKey) > 128 || hasUnicodeControl(mutation.IdempotencyKey) {
		return fmt.Errorf("%w: invalid idempotency key", errInvalidPolicyMutation)
	}
	allowedAction := map[string]bool{
		"policy.application_mode": true, "policy.application_change": true,
		"policy.rule_create": true, "policy.rule_edit": true, "policy.rule_validate": true,
		"policy.rule_activate": true, "policy.rule_submit": true, "policy.rule_approve": true,
		"policy.rule_disable": true, "policy.rule_archive": true,
		"policy.rule_priority":      true,
		"policy.rule_bulk_activate": true, "policy.rule_bulk_disable": true, "policy.rule_bulk_publish": true,
		"policy.rule_override": true, "policy.rollback": true, "policy.ai_propose": true,
		"policy.ai_instruction_retention": true,
		"policy.role_scope":               true,
	}
	if !allowedAction[mutation.Action] || !validPolicyIdentifier(mutation.SourceScreen, 32) ||
		!validPolicyIdentifier(mutation.Target, 256) || len(mutation.ActorHMAC) != sha256.Size ||
		strings.TrimSpace(mutation.Summary) == "" || len([]rune(mutation.Summary)) > 2000 || hasUnicodeControl(mutation.Summary) {
		return fmt.Errorf("%w: invalid audit metadata", errInvalidPolicyMutation)
	}
	if mutation.CorrelationID == "" {
		return fmt.Errorf("%w: correlation id is required", errInvalidPolicyMutation)
	}
	if _, err := uuid.Parse(mutation.CorrelationID); err != nil {
		return fmt.Errorf("%w: invalid correlation id", errInvalidPolicyMutation)
	}
	if mutation.Details == nil {
		mutation.Details = map[string]any{}
	}
	raw, err := json.Marshal(mutation.Details)
	if err != nil || len(raw) > 64<<10 {
		return fmt.Errorf("%w: invalid audit details", errInvalidPolicyMutation)
	}
	return nil
}

func (s *PolicyLifecycleStore) Mutate(ctx context.Context, rawTenant string, mutation policyMutation, apply func(*tenantPolicyDocument) error) (tenantPolicySnapshot, policyVersionEvent, error) {
	tenantID, err := normalizePolicyTenant(rawTenant)
	if err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, err
	}
	if mutation.Details == nil {
		mutation.Details = map[string]any{}
	}
	if err := validatePolicyMutation(mutation); err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, err
	}
	s.semanticMu.RLock()
	defer s.semanticMu.RUnlock()
	if s.db != nil {
		if err := s.ensurePG(ctx, tenantID); err != nil {
			return tenantPolicySnapshot{}, policyVersionEvent{}, err
		}
		return s.mutatePG(ctx, tenantID, mutation, apply)
	}
	return s.mutateMemory(ctx, tenantID, mutation, apply)
}

// Replay returns the original committed version for a repeated mutation before
// request-specific state validation runs. This makes retries stable even when
// the successful first request changed the lifecycle state being validated.
func (s *PolicyLifecycleStore) Replay(ctx context.Context, rawTenant, key string, requestHash [sha256.Size]byte) (tenantPolicySnapshot, policyVersionEvent, bool, error) {
	tenantID, err := normalizePolicyTenant(rawTenant)
	if err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, false, err
	}
	key = strings.TrimSpace(key)
	if key == "" {
		return tenantPolicySnapshot{}, policyVersionEvent{}, false, nil
	}
	if len(key) < 8 || len(key) > 128 || hasUnicodeControl(key) {
		return tenantPolicySnapshot{}, policyVersionEvent{}, false, fmt.Errorf("%w: invalid idempotency key", errInvalidPolicyMutation)
	}
	if s.db != nil {
		if err := s.ensurePG(ctx, tenantID); err != nil {
			return tenantPolicySnapshot{}, policyVersionEvent{}, false, err
		}
		var storedHash []byte
		var revision int64
		err := s.db.QueryRowContext(ctx, `SELECT request_hash, revision FROM demo.policy_idempotency
			WHERE tenant_id=$1 AND request_key=$2`, tenantID, key).Scan(&storedHash, &revision)
		if errors.Is(err, sql.ErrNoRows) {
			return tenantPolicySnapshot{}, policyVersionEvent{}, false, nil
		}
		if err != nil {
			return tenantPolicySnapshot{}, policyVersionEvent{}, false, fmt.Errorf("load policy idempotency record: %w", err)
		}
		if !bytes.Equal(storedHash, requestHash[:]) {
			return tenantPolicySnapshot{}, policyVersionEvent{}, false, errPolicyIdempotencyConflict
		}
		snapshot, event, err := s.snapshotAndEventPG(ctx, tenantID, revision)
		return snapshot, event, err == nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.ensureMemoryLocked(tenantID); err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, false, err
	}
	record, ok := s.idempotency[tenantID][key]
	if !ok {
		return tenantPolicySnapshot{}, policyVersionEvent{}, false, nil
	}
	if record.Hash != requestHash {
		return tenantPolicySnapshot{}, policyVersionEvent{}, false, errPolicyIdempotencyConflict
	}
	snapshot, event, err := s.memoryVersionLocked(tenantID, record.Revision)
	return snapshot, event, err == nil, err
}

func (s *PolicyLifecycleStore) mutateMemory(ctx context.Context, tenantID string, mutation policyMutation, apply func(*tenantPolicyDocument) error) (tenantPolicySnapshot, policyVersionEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, err := s.ensureMemoryLocked(tenantID)
	if err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, err
	}
	if records := s.idempotency[tenantID]; records != nil {
		if record, ok := records[mutation.IdempotencyKey]; ok {
			if record.Hash != mutation.RequestHash {
				return tenantPolicySnapshot{}, policyVersionEvent{}, errPolicyIdempotencyConflict
			}
			return s.memoryVersionLocked(tenantID, record.Revision)
		}
	}
	if mutation.ExpectedRevision != current.Revision {
		return tenantPolicySnapshot{}, policyVersionEvent{}, &policyRevisionConflictError{Expected: mutation.ExpectedRevision, Current: current.Revision}
	}
	document, err := cloneTenantPolicyDocument(current.Document)
	if err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, err
	}
	if err := apply(&document); err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, err
	}
	document, err = validateTenantPolicyDocument(document)
	if err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, err
	}
	if err := s.validateReferenceCatalogs(ctx, tenantID, document, nil); err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, err
	}
	revision := current.Revision + 1
	version, _, err := policyVersion(revision, document)
	if err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, err
	}
	now := time.Now().UTC()
	next := tenantPolicySnapshot{TenantID: tenantID, Revision: revision, Version: version, Document: document, UpdatedAt: now}
	event := policyVersionEvent{
		TenantID: tenantID, Revision: revision, Version: version, ParentVersion: current.Version,
		Document: document, Action: mutation.Action, SourceScreen: mutation.SourceScreen, Target: mutation.Target,
		ActorID: actorAuditID(mutation.ActorHMAC), Summary: mutation.Summary, Details: cloneDetails(mutation.Details),
		CorrelationID: mutation.CorrelationID, CreatedAt: now,
	}
	s.heads[tenantID] = next
	s.history[tenantID] = append(s.history[tenantID], event)
	if s.idempotency[tenantID] == nil {
		s.idempotency[tenantID] = make(map[string]policyIdempotencyRecord)
	}
	s.idempotency[tenantID][mutation.IdempotencyKey] = policyIdempotencyRecord{Hash: mutation.RequestHash, Revision: revision}
	cloned, err := clonePolicySnapshot(next)
	return cloned, event, err
}

func (s *PolicyLifecycleStore) memoryVersionLocked(tenantID string, revision int64) (tenantPolicySnapshot, policyVersionEvent, error) {
	for _, event := range s.history[tenantID] {
		if event.Revision != revision {
			continue
		}
		snapshot := tenantPolicySnapshot{TenantID: tenantID, Revision: event.Revision, Version: event.Version, Document: event.Document, UpdatedAt: event.CreatedAt}
		cloned, err := clonePolicySnapshot(snapshot)
		return cloned, event, err
	}
	return tenantPolicySnapshot{}, policyVersionEvent{}, errPolicyVersionNotFound
}

func (s *PolicyLifecycleStore) mutatePG(ctx context.Context, tenantID string, mutation policyMutation, apply func(*tenantPolicyDocument) error) (tenantPolicySnapshot, policyVersionEvent, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, fmt.Errorf("begin policy publication: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockPolicySemanticMutationPG(ctx, tx, tenantID); err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, err
	}

	var storedHash []byte
	var storedRevision int64
	err = tx.QueryRowContext(ctx, `SELECT request_hash, revision FROM demo.policy_idempotency
		WHERE tenant_id = $1 AND request_key = $2`, tenantID, mutation.IdempotencyKey).Scan(&storedHash, &storedRevision)
	if err == nil {
		if !bytes.Equal(storedHash, mutation.RequestHash[:]) {
			return tenantPolicySnapshot{}, policyVersionEvent{}, errPolicyIdempotencyConflict
		}
		return loadPolicyVersionTx(ctx, tx, tenantID, storedRevision)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return tenantPolicySnapshot{}, policyVersionEvent{}, fmt.Errorf("load policy idempotency record: %w", err)
	}

	var current tenantPolicySnapshot
	var currentRaw []byte
	current.TenantID = tenantID
	if err := tx.QueryRowContext(ctx, `SELECT revision, version, document, updated_at
		FROM demo.policy_heads WHERE tenant_id = $1 FOR UPDATE`, tenantID).
		Scan(&current.Revision, &current.Version, &currentRaw, &current.UpdatedAt); err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, fmt.Errorf("lock policy head: %w", err)
	}
	// A concurrent identical request can insert its receipt while this
	// transaction waits for the head lock. Recheck under the serialization
	// point before applying stale-revision validation.
	err = tx.QueryRowContext(ctx, `SELECT request_hash, revision FROM demo.policy_idempotency
		WHERE tenant_id = $1 AND request_key = $2`, tenantID, mutation.IdempotencyKey).Scan(&storedHash, &storedRevision)
	if err == nil {
		if !bytes.Equal(storedHash, mutation.RequestHash[:]) {
			return tenantPolicySnapshot{}, policyVersionEvent{}, errPolicyIdempotencyConflict
		}
		return loadPolicyVersionTx(ctx, tx, tenantID, storedRevision)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return tenantPolicySnapshot{}, policyVersionEvent{}, fmt.Errorf("recheck policy idempotency record: %w", err)
	}
	if mutation.ExpectedRevision != current.Revision {
		return tenantPolicySnapshot{}, policyVersionEvent{}, &policyRevisionConflictError{Expected: mutation.ExpectedRevision, Current: current.Revision}
	}
	if err := json.Unmarshal(currentRaw, &current.Document); err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, fmt.Errorf("decode policy head: %w", err)
	}
	document, err := cloneTenantPolicyDocument(current.Document)
	if err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, err
	}
	if err := apply(&document); err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, err
	}
	document, err = validateTenantPolicyDocument(document)
	if err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, err
	}
	if err := s.validateReferenceCatalogs(ctx, tenantID, document, tx); err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, err
	}
	revision := current.Revision + 1
	version, documentRaw, err := policyVersion(revision, document)
	if err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, err
	}
	detailsRaw, err := json.Marshal(mutation.Details)
	if err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, err
	}
	publishedAt := time.Now().UTC()
	if _, err := tx.ExecContext(ctx, `INSERT INTO demo.policy_versions
		(tenant_id, revision, version, parent_version, document, action, source_screen, target,
		 actor_hmac, summary, details, correlation_id, created_at)
		VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7,$8,$9,$10,$11::jsonb,$12,$13)`,
		tenantID, revision, version, current.Version, documentRaw, mutation.Action, mutation.SourceScreen,
		mutation.Target, mutation.ActorHMAC, mutation.Summary, detailsRaw, mutation.CorrelationID, publishedAt); err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, fmt.Errorf("insert policy version: %w", err)
	}
	result, err := tx.ExecContext(ctx, `UPDATE demo.policy_heads
		SET revision=$1, version=$2, document=$3::jsonb, updated_at=$4
		WHERE tenant_id=$5 AND revision=$6`, revision, version, documentRaw, publishedAt, tenantID, current.Revision)
	if err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, fmt.Errorf("publish policy head: %w", err)
	}
	if rows, _ := result.RowsAffected(); rows != 1 {
		return tenantPolicySnapshot{}, policyVersionEvent{}, &policyRevisionConflictError{Expected: current.Revision, Current: current.Revision + 1}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_admin
		(tenant_id, actor_hmac, action, target, reason, version_from, version_to, outcome)
		VALUES ($1,$2,$3,$4,$5,$6,$7,'ok')`, tenantID, mutation.ActorHMAC, mutation.Action,
		mutation.Target, mutation.Summary, current.Version, version); err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, fmt.Errorf("insert policy audit: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO demo.policy_idempotency
		(tenant_id, request_key, request_hash, revision, created_at)
		VALUES ($1,$2,$3,$4,now())`, tenantID, mutation.IdempotencyKey, mutation.RequestHash[:], revision); err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, fmt.Errorf("insert policy idempotency record: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, fmt.Errorf("%w: %v", errPolicyCommitUnknown, err)
	}
	event := policyVersionEvent{
		TenantID: tenantID, Revision: revision, Version: version, ParentVersion: current.Version,
		Document: document, Action: mutation.Action, SourceScreen: mutation.SourceScreen, Target: mutation.Target,
		ActorID: actorAuditID(mutation.ActorHMAC), Summary: mutation.Summary, Details: cloneDetails(mutation.Details),
		CorrelationID: mutation.CorrelationID, CreatedAt: publishedAt,
	}
	return tenantPolicySnapshot{
		TenantID: tenantID, Revision: revision, Version: version, Document: document, UpdatedAt: publishedAt,
	}, event, nil
}

func policySemanticLockKey(tenantID string) int64 {
	sum := sha256.Sum256([]byte("aifw-policy-semantic-v1\x00" + tenantID))
	return int64(binary.BigEndian.Uint64(sum[:8]))
}

func lockPolicySemanticMutationPG(ctx context.Context, tx *sql.Tx, tenantID string) error {
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, policySemanticLockKey(tenantID)); err != nil {
		return fmt.Errorf("lock policy catalog identities: %w", err)
	}
	return nil
}

// withSemanticMutation gives catalog identity changes the same serialization
// point as policy publication. The callback must use tx for PostgreSQL writes;
// memory callbacks receive nil and are protected by semanticMu.
func (s *PolicyLifecycleStore) withSemanticMutation(ctx context.Context, rawTenant string, mutate func(context.Context, string, *sql.Tx) error) error {
	if s == nil || mutate == nil {
		return errors.New("policy lifecycle store is unavailable")
	}
	tenantID, err := normalizePolicyTenant(rawTenant)
	if err != nil {
		return err
	}
	s.semanticMu.Lock()
	defer s.semanticMu.Unlock()

	if s.db == nil {
		return mutate(ctx, tenantID, nil)
	}
	if err := s.ensurePG(ctx, tenantID); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin policy catalog identity mutation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := lockPolicySemanticMutationPG(ctx, tx, tenantID); err != nil {
		return err
	}
	if err := mutate(ctx, tenantID, tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit policy catalog identity mutation: %w", err)
	}
	return nil
}

func (s *PolicyLifecycleStore) validateReferenceCatalogs(ctx context.Context, tenantID string, document tenantPolicyDocument, tx *sql.Tx) error {
	if s.toolsStore != nil {
		known, err := s.knownApplicationReferences(ctx, tenantID, tx)
		if err != nil {
			return fmt.Errorf("validate policy application references: %w", err)
		}
		for applicationID := range document.ApplicationIntents {
			if _, ok := known[applicationID]; !ok {
				return fmt.Errorf("%w: unknown application %q", errInvalidPolicyMutation, applicationID)
			}
		}
		for _, rule := range document.Rules {
			for _, applicationID := range append(append([]string{}, rule.Conditions.Applications...), rule.Exceptions.Applications...) {
				if _, ok := known[applicationID]; !ok {
					return fmt.Errorf("%w: unknown application %q", errInvalidPolicyMutation, applicationID)
				}
			}
		}
	}
	if s.roleMgr != nil {
		known, err := s.knownRoleReferences(ctx, tenantID, tx)
		if err != nil {
			return fmt.Errorf("validate policy role references: %w", err)
		}
		for _, rule := range document.Rules {
			for _, rawRole := range append(append([]string{}, rule.Conditions.Roles...), rule.Exceptions.Roles...) {
				role, err := normalizeRoleReference(rawRole)
				if err != nil {
					return err
				}
				if _, ok := known[role]; !ok {
					return fmt.Errorf("%w: unknown role %q", errInvalidPolicyMutation, rawRole)
				}
			}
		}
	}
	return nil
}

func (s *PolicyLifecycleStore) knownApplicationReferences(ctx context.Context, tenantID string, tx *sql.Tx) (map[string]struct{}, error) {
	known := make(map[string]struct{}, len(builtinTools))
	for _, tool := range builtinTools {
		known[tool.ID] = struct{}{}
	}
	if tx == nil {
		tools, err := s.toolsStore.List(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		for _, tool := range tools {
			known[tool.ID] = struct{}{}
		}
		return known, nil
	}
	if s.toolsStore.db == nil || s.toolsStore.db != s.db {
		return nil, errPolicyCatalogStoreMismatch
	}
	rows, err := tx.QueryContext(ctx, `SELECT id FROM demo.monitored_tools WHERE tenant_id=$1`, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list monitored application identities: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var applicationID string
		if err := rows.Scan(&applicationID); err != nil {
			return nil, fmt.Errorf("scan monitored application identity: %w", err)
		}
		known[applicationID] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list monitored application identity rows: %w", err)
	}
	return known, nil
}

func (s *PolicyLifecycleStore) knownRoleReferences(ctx context.Context, tenantID string, tx *sql.Tx) (map[string]struct{}, error) {
	known := map[string]struct{}{}
	var roleNames []string
	if tx != nil && tenantID != "" && tenantID != "meridian" {
		if stateStore, ok := s.roleMgr.stateStore.(*orgRegistryRoleStateStore); ok && stateStore != nil && stateStore.registry != nil && stateStore.registry.db != nil {
			if stateStore.registry.db != s.db {
				return nil, errors.New("policy and role catalogs do not share a database")
			}
			var raw []byte
			err := tx.QueryRowContext(ctx, `SELECT policy_roles FROM demo.org_registry WHERE tenant_id=$1`, tenantID).Scan(&raw)
			if err != nil {
				return nil, fmt.Errorf("load durable role identities: %w", err)
			}
			roles, err := decodePolicyRoles(ctx, tenantID, raw)
			if err != nil {
				return nil, err
			}
			roleNames = make([]string, 0, len(roles))
			for _, role := range roles {
				roleNames = append(roleNames, role.Name)
			}
		}
	}
	if roleNames == nil {
		s.roleMgr.mu.RLock()
		roles := s.roleMgr.getRolesForTenant(tenantID)
		roleNames = make([]string, 0, len(roles))
		for _, role := range roles {
			roleNames = append(roleNames, role.Name)
		}
		s.roleMgr.mu.RUnlock()
	}
	for _, rawRole := range roleNames {
		name, err := normalizeRoleReference(rawRole)
		if err != nil {
			return nil, err
		}
		known[name] = struct{}{}
	}
	return known, nil
}

func loadPolicyVersionTx(ctx context.Context, tx *sql.Tx, tenantID string, revision int64) (tenantPolicySnapshot, policyVersionEvent, error) {
	var event policyVersionEvent
	var documentRaw, detailsRaw, actor []byte
	event.TenantID = tenantID
	if err := tx.QueryRowContext(ctx, `SELECT revision, version, COALESCE(parent_version,''), document,
		action, source_screen, target, actor_hmac, summary, details, correlation_id::text, created_at
		FROM demo.policy_versions WHERE tenant_id=$1 AND revision=$2`, tenantID, revision).
		Scan(&event.Revision, &event.Version, &event.ParentVersion, &documentRaw, &event.Action,
			&event.SourceScreen, &event.Target, &actor, &event.Summary, &detailsRaw, &event.CorrelationID, &event.CreatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return tenantPolicySnapshot{}, policyVersionEvent{}, errPolicyVersionNotFound
		}
		return tenantPolicySnapshot{}, policyVersionEvent{}, fmt.Errorf("load policy version: %w", err)
	}
	if err := json.Unmarshal(documentRaw, &event.Document); err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, err
	}
	if err := json.Unmarshal(detailsRaw, &event.Details); err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, err
	}
	event.ActorID = actorAuditID(actor)
	snapshot := tenantPolicySnapshot{TenantID: tenantID, Revision: revision, Version: event.Version, Document: event.Document, UpdatedAt: event.CreatedAt}
	return snapshot, event, nil
}

func (s *PolicyLifecycleStore) snapshotAndEventPG(ctx context.Context, tenantID string, revision int64) (tenantPolicySnapshot, policyVersionEvent, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, err
	}
	defer func() { _ = tx.Rollback() }()
	snapshot, event, err := loadPolicyVersionTx(ctx, tx, tenantID, revision)
	if err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, err
	}
	if err := tx.Commit(); err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, err
	}
	return snapshot, event, nil
}

func (s *PolicyLifecycleStore) History(ctx context.Context, rawTenant string, limit int, target string) ([]policyVersionEvent, error) {
	tenantID, err := normalizePolicyTenant(rawTenant)
	if err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if s.db != nil {
		if err := s.ensurePG(ctx, tenantID); err != nil {
			return nil, err
		}
		query := `SELECT revision, version, COALESCE(parent_version,''), action, source_screen, target,
			actor_hmac, summary, details, correlation_id::text, created_at
			FROM demo.policy_versions WHERE tenant_id=$1`
		args := []any{tenantID}
		if target != "" {
			query += ` AND target=$2`
			args = append(args, target)
		}
		query += fmt.Sprintf(` ORDER BY revision DESC LIMIT %d`, limit)
		rows, err := s.db.QueryContext(ctx, query, args...)
		if err != nil {
			return nil, fmt.Errorf("list policy history: %w", err)
		}
		defer rows.Close()
		out := make([]policyVersionEvent, 0, limit)
		for rows.Next() {
			var event policyVersionEvent
			var actor, detailsRaw []byte
			event.TenantID = tenantID
			if err := rows.Scan(&event.Revision, &event.Version, &event.ParentVersion, &event.Action,
				&event.SourceScreen, &event.Target, &actor, &event.Summary, &detailsRaw,
				&event.CorrelationID, &event.CreatedAt); err != nil {
				return nil, err
			}
			event.ActorID = actorAuditID(actor)
			if err := json.Unmarshal(detailsRaw, &event.Details); err != nil {
				return nil, err
			}
			out = append(out, event)
		}
		return out, rows.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.ensureMemoryLocked(tenantID); err != nil {
		return nil, err
	}
	history := s.history[tenantID]
	out := make([]policyVersionEvent, 0, min(limit, len(history)))
	for i := len(history) - 1; i >= 0 && len(out) < limit; i-- {
		if target != "" && history[i].Target != target {
			continue
		}
		event := history[i]
		event.Document = tenantPolicyDocument{}
		event.Details = cloneDetails(event.Details)
		out = append(out, event)
	}
	return out, nil
}

func (s *PolicyLifecycleStore) Version(ctx context.Context, rawTenant string, revision int64) (tenantPolicySnapshot, policyVersionEvent, error) {
	tenantID, err := normalizePolicyTenant(rawTenant)
	if err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, err
	}
	if revision < 1 {
		return tenantPolicySnapshot{}, policyVersionEvent{}, errPolicyVersionNotFound
	}
	if s.db != nil {
		return s.snapshotAndEventPG(ctx, tenantID, revision)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.ensureMemoryLocked(tenantID); err != nil {
		return tenantPolicySnapshot{}, policyVersionEvent{}, err
	}
	return s.memoryVersionLocked(tenantID, revision)
}

// ApplicationReferenced reports whether any immutable policy version refers
// to an inventory ID. Referenced identities are retained so historical views
// and rollback cannot silently acquire a different domain meaning.
func (s *PolicyLifecycleStore) ApplicationReferenced(ctx context.Context, rawTenant, applicationID string) (bool, error) {
	tenantID, err := normalizePolicyTenant(rawTenant)
	applicationID = strings.TrimSpace(applicationID)
	if err != nil || !validPolicyIdentifier(applicationID, 128) {
		return false, fmt.Errorf("%w: invalid application reference", errInvalidPolicyMutation)
	}
	if s.db != nil {
		if err := s.ensurePG(ctx, tenantID); err != nil {
			return false, err
		}
		return applicationReferencedPG(ctx, s.db, tenantID, applicationID)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.ensureMemoryLocked(tenantID); err != nil {
		return false, err
	}
	return s.applicationReferencedMemoryLocked(tenantID, applicationID), nil
}

type policyQueryRower interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func applicationReferencedPG(ctx context.Context, query policyQueryRower, tenantID, applicationID string) (bool, error) {
	var exists bool
	err := query.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM demo.policy_versions AS versions
		WHERE tenant_id=$1 AND (
			(document->'application_intents') ? $2 OR EXISTS (
				SELECT 1
				FROM jsonb_array_elements(COALESCE(versions.document->'rules', '[]'::jsonb)) AS rule(document)
				CROSS JOIN LATERAL jsonb_array_elements_text(
					COALESCE(rule.document->'conditions'->'applications', '[]'::jsonb) ||
					COALESCE(rule.document->'exceptions'->'applications', '[]'::jsonb)
				) AS application(reference)
				WHERE application.reference=$2
			)
		)
	)`, tenantID, applicationID).Scan(&exists)
	return exists, err
}

func (s *PolicyLifecycleStore) applicationReferencedMemoryLocked(tenantID, applicationID string) bool {
	for _, event := range s.history[tenantID] {
		if documentReferencesApplication(event.Document, applicationID) {
			return true
		}
	}
	return false
}

// RoleReferenced reports whether any immutable policy version refers to the
// role in a rule condition or exception. Comparison follows rule matching and
// is case-insensitive.
func (s *PolicyLifecycleStore) RoleReferenced(ctx context.Context, rawTenant, rawRole string) (bool, error) {
	tenantID, err := normalizePolicyTenant(rawTenant)
	if err != nil {
		return false, err
	}
	role, err := normalizeRoleReference(rawRole)
	if err != nil {
		return false, err
	}
	if s.db != nil {
		if err := s.ensurePG(ctx, tenantID); err != nil {
			return false, err
		}
		return roleReferencedPG(ctx, s.db, tenantID, role)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.ensureMemoryLocked(tenantID); err != nil {
		return false, err
	}
	return s.roleReferencedMemoryLocked(tenantID, role), nil
}

func roleReferencedPG(ctx context.Context, query policyQueryRower, tenantID, role string) (bool, error) {
	var exists bool
	err := query.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM demo.policy_versions AS versions
		WHERE tenant_id=$1 AND EXISTS (
			SELECT 1
			FROM jsonb_array_elements(COALESCE(versions.document->'rules', '[]'::jsonb)) AS rule(document)
			CROSS JOIN LATERAL jsonb_array_elements_text(
				COALESCE(rule.document->'conditions'->'roles', '[]'::jsonb) ||
				COALESCE(rule.document->'exceptions'->'roles', '[]'::jsonb)
			) AS role_reference(reference)
			WHERE lower(role_reference.reference)=$2
		)
	)`, tenantID, role).Scan(&exists)
	return exists, err
}

func (s *PolicyLifecycleStore) roleReferencedMemoryLocked(tenantID, role string) bool {
	for _, event := range s.history[tenantID] {
		if documentReferencesRole(event.Document, role) {
			return true
		}
	}
	return false
}

func normalizeRoleReference(raw string) (string, error) {
	role := strings.ToLower(strings.Join(strings.Fields(raw), " "))
	if role == "" || len([]rune(role)) > 128 || hasUnicodeControl(role) {
		return "", fmt.Errorf("%w: invalid role reference", errInvalidPolicyMutation)
	}
	return role, nil
}

func documentReferencesApplication(document tenantPolicyDocument, applicationID string) bool {
	if _, exists := document.ApplicationIntents[applicationID]; exists {
		return true
	}
	for _, rule := range document.Rules {
		if conditionsReferenceApplication(rule.Conditions, applicationID) ||
			conditionsReferenceApplication(rule.Exceptions, applicationID) {
			return true
		}
	}
	return false
}

func conditionsReferenceApplication(conditions ruleConditions, applicationID string) bool {
	for _, candidate := range conditions.Applications {
		if candidate == applicationID {
			return true
		}
	}
	return false
}

func documentReferencesRole(document tenantPolicyDocument, role string) bool {
	for _, rule := range document.Rules {
		if conditionsReferenceRole(rule.Conditions, role) || conditionsReferenceRole(rule.Exceptions, role) {
			return true
		}
	}
	return false
}

func conditionsReferenceRole(conditions ruleConditions, role string) bool {
	for _, candidate := range conditions.Roles {
		if strings.EqualFold(strings.Join(strings.Fields(candidate), " "), role) {
			return true
		}
	}
	return false
}

func clonePolicySnapshot(snapshot tenantPolicySnapshot) (tenantPolicySnapshot, error) {
	document, err := cloneTenantPolicyDocument(snapshot.Document)
	if err != nil {
		return tenantPolicySnapshot{}, err
	}
	snapshot.Document = document
	return snapshot, nil
}

func cloneDetails(details map[string]any) map[string]any {
	if details == nil {
		return map[string]any{}
	}
	raw, err := json.Marshal(details)
	if err != nil {
		return map[string]any{}
	}
	var out map[string]any
	if json.Unmarshal(raw, &out) != nil || out == nil {
		return map[string]any{}
	}
	return out
}

func nonNilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
