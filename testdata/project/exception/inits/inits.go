package inits

import "unsafe"

// The first init is excepted.
//
//halvet:exception init allow.pkg=unsafe h=e476fe5df01b6db02907b54eae3807aa
func init() { _ = unsafe.Sizeof(0) }

// The second init is not.
func init() { _ = unsafe.Alignof(0) }
