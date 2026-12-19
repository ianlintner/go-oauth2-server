// Package jwtstate implements the persistent state shared by SQLite and
// PostgreSQL for RFC 7523 assertions. Both adapters use the same `?`
// placeholder vocabulary (PostgreSQL rebinds it to $n).
package jwtstate

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/ianlintner/go-oauth2-server/internal/oauth"
)

// DB is the subset of database/sql both adapters expose.
type DB interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func list(v []string) string {
	if v == nil {
		v = []string{}
	}
	b, err := json.Marshal(v)
	if err != nil { // unreachable for []string
		panic(err)
	}
	return string(b)
}

func decode(s string) ([]string, error) {
	var v []string
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		return nil, fmt.Errorf("jwtstate: corrupt list column: %w", err)
	}
	return v, nil
}

// GetUserBy supports the two extra lookups RFC 7523 subject mapping needs.
// column is a constant chosen by the caller, never user input.
func GetUserBy(ctx context.Context, db DB, column, value string) (oauth.User, error) {
	var (
		u      oauth.User
		scopes string
		acrs   string
	)
	err := db.QueryRowContext(ctx,
		`SELECT id, username, password_hash, email, scopes, acr_levels FROM users WHERE `+column+` = ?`, value).
		Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Email, &scopes, &acrs)
	if errors.Is(err, sql.ErrNoRows) {
		return oauth.User{}, oauth.ErrNotFound
	}
	if err != nil {
		return oauth.User{}, err
	}
	if u.Scopes, err = decode(scopes); err != nil {
		return oauth.User{}, err
	}
	if u.ACRLevels, err = decode(acrs); err != nil {
		return oauth.User{}, err
	}
	return u, nil
}

// TrustedIssuerRepo persists trusted JWT-bearer issuers.
type TrustedIssuerRepo struct {
	db     DB
	mapErr func(error) error
}

func NewTrustedIssuerRepo(db DB, mapErr func(error) error) *TrustedIssuerRepo {
	return &TrustedIssuerRepo{db: db, mapErr: mapErr}
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func scanIssuer(row interface{ Scan(...any) error }) (oauth.TrustedIssuer, error) {
	var (
		ti                 oauth.TrustedIssuer
		audiences, clients string
		jit, enabled       int
		created, updated   int64
	)
	err := row.Scan(&ti.ID, &ti.Issuer, &ti.JWKSURI, &audiences, &ti.SubjectMapping,
		&jit, &clients, &enabled, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return oauth.TrustedIssuer{}, oauth.ErrNotFound
	}
	if err != nil {
		return oauth.TrustedIssuer{}, err
	}
	ti.JITProvision = jit == 1
	ti.Enabled = enabled == 1
	ti.CreatedAt = time.Unix(0, created).UTC()
	ti.UpdatedAt = time.Unix(0, updated).UTC()
	if ti.AllowedAudiences, err = decode(audiences); err != nil {
		return oauth.TrustedIssuer{}, err
	}
	if ti.AllowedClientIDs, err = decode(clients); err != nil {
		return oauth.TrustedIssuer{}, err
	}
	return ti, nil
}

func (r *TrustedIssuerRepo) Put(ctx context.Context, ti oauth.TrustedIssuer) error {
	created, updated := ti.CreatedAt.UnixNano(), ti.UpdatedAt.UnixNano()
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO trusted_issuers
		 (id, issuer, jwks_uri, allowed_audiences, subject_mapping, jit_provision, allowed_client_ids, enabled, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (id) DO UPDATE SET
		  issuer = excluded.issuer, jwks_uri = excluded.jwks_uri,
		  allowed_audiences = excluded.allowed_audiences, subject_mapping = excluded.subject_mapping,
		  jit_provision = excluded.jit_provision, allowed_client_ids = excluded.allowed_client_ids,
		  enabled = excluded.enabled, updated_at = excluded.updated_at`,
		ti.ID, ti.Issuer, ti.JWKSURI, list(ti.AllowedAudiences), ti.SubjectMapping,
		boolInt(ti.JITProvision), list(ti.AllowedClientIDs), boolInt(ti.Enabled), created, updated)
	return r.mapErr(err)
}

func (r *TrustedIssuerRepo) Get(ctx context.Context, issuer string) (oauth.TrustedIssuer, error) {
	return scanIssuer(r.db.QueryRowContext(ctx,
		`SELECT id, issuer, jwks_uri, allowed_audiences, subject_mapping, jit_provision,
		        allowed_client_ids, enabled, created_at, updated_at
		 FROM trusted_issuers WHERE issuer = ?`, issuer))
}

func (r *TrustedIssuerRepo) List(ctx context.Context) ([]oauth.TrustedIssuer, error) {
	rows, err := r.db.QueryContext(ctx,
		`SELECT id, issuer, jwks_uri, allowed_audiences, subject_mapping, jit_provision,
		        allowed_client_ids, enabled, created_at, updated_at
		 FROM trusted_issuers ORDER BY issuer`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []oauth.TrustedIssuer
	for rows.Next() {
		ti, err := scanIssuer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, ti)
	}
	return out, rows.Err()
}

func (r *TrustedIssuerRepo) Delete(ctx context.Context, id string) error {
	res, err := r.db.ExecContext(ctx, `DELETE FROM trusted_issuers WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return oauth.ErrNotFound
	}
	return nil
}

// JWTReplayRepo records jti values for the duration of their assertion.
type JWTReplayRepo struct{ db DB }

func NewJWTReplayRepo(db DB) *JWTReplayRepo { return &JWTReplayRepo{db: db} }

func (r *JWTReplayRepo) InsertIfAbsent(ctx context.Context, scope, jti string, now, expiresAt time.Time) error {
	if _, err := r.db.ExecContext(ctx, `DELETE FROM jwt_replays WHERE expires_at <= ?`, now.UnixNano()); err != nil {
		return err
	}
	res, err := r.db.ExecContext(ctx,
		`INSERT INTO jwt_replays (scope, jti, expires_at) VALUES (?, ?, ?)
		 ON CONFLICT (scope, jti) DO NOTHING`, scope, jti, expiresAt.UnixNano())
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return oauth.ErrConflict
	}
	return nil
}

// ReauthRepo makes a re-authentication binding single use across replicas and
// restarts: consuming the same binding hash twice returns ErrAlreadyConsumed,
// so however many times the post-login continuation is replayed, at most one
// code can be issued. Entries live until expiresAt (the reauth TTL); expired
// rows are pruned on the next consume so a later, genuinely new reauth can
// reuse the hash.
type ReauthRepo struct{ db DB }

func NewReauthRepo(db DB) *ReauthRepo { return &ReauthRepo{db: db} }

func (r *ReauthRepo) ConsumeReauth(ctx context.Context, bindingHash string, now, expiresAt time.Time) error {
	if _, err := r.db.ExecContext(ctx, `DELETE FROM reauth_bindings WHERE expires_at <= ?`, now.UnixNano()); err != nil {
		return err
	}
	res, err := r.db.ExecContext(ctx,
		`INSERT INTO reauth_bindings (binding_hash, expires_at) VALUES (?, ?)
		 ON CONFLICT (binding_hash) DO NOTHING`, bindingHash, expiresAt.UnixNano())
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return oauth.ErrAlreadyConsumed
	}
	return nil
}
