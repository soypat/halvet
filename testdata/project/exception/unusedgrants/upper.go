package unusedgrants

import (
	"strings"
	"unsafe"
)

// Upper needs unsafe only: os is not used and strings is not prohibited.
//
//halvet:exception Upper allow.pkg=unsafe allow.pkg=os allow.sym=strings.ToUpper h=7f9f5513a5bd9d0a6aa747a58342ea02
func Upper(b []byte) string { return strings.ToUpper(unsafe.String(unsafe.SliceData(b), len(b))) }
