package bannedgrant

import "os"

// Lookup tries to except a banned item.
//
//halvet:exception Lookup allow.sym=os.Getenv h=4a7c8b239dc04fe46db8fea6919f4f5b
func Lookup() string { return os.Getenv("A") }
