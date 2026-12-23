package store

import _ "embed"

//go:embed schema.sql
var initial string

// SubnetUpgrade binds legacy data to the observed Kea subnet ID.
//
//go:embed subnet.sql
var SubnetUpgrade string

// Schema is the administrator's complete installation for a new database.
var Schema = initial + "\n" + SubnetUpgrade
