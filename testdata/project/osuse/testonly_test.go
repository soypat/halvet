package osuse_test

import (
	"net"
	"os"
	"testing"
)

func TestMain(m *testing.M) { os.Exit(m.Run()) }

func TestDial(t *testing.T) {
	if _, err := net.Dial("tcp", "127.0.0.1:1"); err == nil {
		t.Skip("unexpected listener")
	}
}
