//go:build race

package ddi

// The race detector makes this code many times slower.
const patience = 10
