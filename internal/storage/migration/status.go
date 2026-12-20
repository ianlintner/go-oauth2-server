// Package migration defines the shared read-only migration status type used by
// the SQLite and PostgreSQL adapters: a point-in-time inspection of which
// embedded migrations a database has applied and which remain pending, never a
// mutation.
package migration

// Status is a point-in-time snapshot of a database's migration state. Applied
// and Pending are sorted strictly ascending and non-nil, so JSON serializes
// them as [] rather than null.
type Status struct {
	Driver         string `json:"driver"`
	DatabaseExists bool   `json:"database_exists"`
	CurrentVersion int    `json:"current_version"`
	LatestVersion  int    `json:"latest_version"`
	Applied        []int  `json:"applied"`
	Pending        []int  `json:"pending"`
	UpToDate       bool   `json:"up_to_date"`
}
