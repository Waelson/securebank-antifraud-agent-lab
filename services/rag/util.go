package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
)

func ioLimit(r io.Reader, n int64) io.Reader { return io.LimitReader(r, n) }

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
