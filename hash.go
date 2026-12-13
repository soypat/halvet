package halvet

import (
	"crypto/sha256"
	"encoding/binary"
	"go/scanner"
	"go/token"
)

// hashGo hashes Go source by tokens: comments dropped, automatic and explicit
// semicolons alike, semicolons before ")" or "}" dropped (the spec allows
// omitting them). Layout and comment edits keep the hash; code edits change it.
func hashGo(src []byte) Hash {
	fset := token.NewFileSet()
	var s scanner.Scanner
	s.Init(fset.AddFile("", fset.Base(), len(src)), src, nil, 0)
	h := sha256.New()
	h.Write([]byte("halvet:go:v1\x00"))
	var buf [binary.MaxVarintLen64 + 1]byte
	semis := 0
	for {
		_, tok, lit := s.Scan()
		if tok == token.SEMICOLON {
			semis++
			continue
		}
		if tok != token.RPAREN && tok != token.RBRACE && tok != token.EOF {
			for ; semis > 0; semis-- {
				h.Write([]byte{byte(token.SEMICOLON)})
			}
		}
		semis = 0
		if tok == token.EOF {
			break
		}
		buf[0] = byte(tok)
		n := 1
		switch tok {
		case token.IDENT, token.INT, token.FLOAT, token.IMAG, token.CHAR, token.STRING, token.ILLEGAL:
			n += binary.PutUvarint(buf[1:], uint64(len(lit)))
			h.Write(buf[:n])
			h.Write([]byte(lit))
		default:
			h.Write(buf[:n])
		}
	}
	return truncHash(h.Sum(nil))
}

// hashBytes hashes a non-Go file's content.
func hashBytes(data []byte) Hash {
	h := sha256.New()
	h.Write([]byte("halvet:file:v1\x00"))
	h.Write(data)
	return truncHash(h.Sum(nil))
}

func truncHash(sum []byte) (h Hash) {
	copy(h[:], sum)
	return h
}
