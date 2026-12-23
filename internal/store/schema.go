package store

import _ "embed"

// Schema is the administrator's initial migration for a dedicated database.
//
//go:embed schema.sql
var Schema string
