// SPDX-License-Identifier: BUSL-1.1

//go:build race

package ddi

// The race detector makes this code many times slower.
const patience = 10
