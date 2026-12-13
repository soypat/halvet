package groupedspec

import "os"

var (
	// Home is excepted.
	//
	//halvet:exception Home allow.sym=os.Getenv h=c422bfad18531f7b90bca5318fa0b15e
	Home = os.Getenv("HOME")
	// User is not.
	User = os.Getenv("USER")
)
