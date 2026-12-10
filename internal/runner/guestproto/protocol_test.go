package guestproto

import (
	"bufio"
	"bytes"
	"testing"
)

func TestExecFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	in := DataFrame("stdout", []byte("hello world\n"))
	if err := WriteFrame(&buf, in); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	if err := WriteFrame(&buf, ExecFrame{Type: "exit", ExitCode: 42}); err != nil {
		t.Fatalf("WriteFrame exit: %v", err)
	}

	br := bufio.NewReader(&buf)
	f1, err := ReadFrame(br)
	if err != nil {
		t.Fatalf("ReadFrame 1: %v", err)
	}
	got, err := f1.DecodeData()
	if err != nil || string(got) != "hello world\n" {
		t.Fatalf("DecodeData = (%q, %v), want (%q, nil)", string(got), err, "hello world\n")
	}
	f2, err := ReadFrame(br)
	if err != nil || f2.Type != "exit" || f2.ExitCode != 42 {
		t.Fatalf("ReadFrame 2 = (%+v, %v), want exit 42", f2, err)
	}
}
