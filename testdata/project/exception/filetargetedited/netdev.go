// Package netdev links into the network stack like lneto's x/netdev.
//
//halvet:exception file:netdev.go allow.pkg=unsafe h=6fff9603f6a6efb1ebb162c8cafd60f0
package netdev

import _ "unsafe" // Needed for go:linkname.

// UseNetdev is provided by the linker.
//
//halvet:exception UseNetdev allow.directive=go:linkname h=23ef17721805cd67cae9c3ce232e06a4
//go:linkname UseNetdev net.useNetdev
func UseNetdev(dev any)

// X was added after blessing: the file target is stale, UseNetdev is not.
var X = 1
