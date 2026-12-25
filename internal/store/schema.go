// SPDX-License-Identifier: BUSL-1.1

package store

import _ "embed"

//go:embed schema.sql
var initial string

// SubnetUpgrade binds legacy data to the observed Kea subnet ID.
//
//go:embed subnet.sql
var SubnetUpgrade string

// IndexUpgrade adds indexes to a database created by an earlier version.
//
//go:embed index.sql
var IndexUpgrade string

//go:embed workers.sql
var workers string

// Update brings a database of an earlier version up to date. Every statement
// is safe to repeat.
var Update = IndexUpgrade + "\n" + workers

// Schema is the administrator's complete installation for a new database.
var Schema = initial + "\n" + SubnetUpgrade + "\n" + Update
