package migrate

// MaxKnownVersion is the highest migration version this binary knows
// how to apply. Bump this constant whenever a new migration file is
// added to the embed tree. At startup the daemon refuses to run
// against a DB whose applied version exceeds this constant
// (store.ErrSchemaTooNew).
//
// TestMaxKnownVersionMatchesEmbeddedMigrations enforces that this equals the
// highest embedded migration, so a new migration without a bump fails CI.
const MaxKnownVersion = 40
