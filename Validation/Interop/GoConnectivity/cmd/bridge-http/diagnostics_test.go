package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func TestCopyCapturePublishesCompleteRecords(t *testing.T) {
	header := make([]byte, 24)
	binary.LittleEndian.PutUint32(header, 0xa1b2c3d4)
	record := make([]byte, 16)
	binary.LittleEndian.PutUint32(record[8:], 4)
	complete := append(append(bytes.Clone(header), record...), 1, 2, 3, 4)
	for _, tail := range [][]byte{nil, record[:3], append(bytes.Clone(record), 1, 2)} {
		var output bytes.Buffer
		records, discarded, err := copyCapture(&output, bytes.NewReader(append(bytes.Clone(complete), tail...)))
		if records != 1 || discarded != len(tail) || !bytes.Equal(output.Bytes(), complete) {
			t.Fatalf("records=%d discarded=%d output=%x", records, discarded, output.Bytes())
		}
		if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("lost reader failure: %v", err)
		}
	}
}

func TestCopyCaptureBounds(t *testing.T) {
	header := make([]byte, 24)
	var output bytes.Buffer
	if _, _, err := copyCapture(&output, bytes.NewReader(header)); err == nil {
		t.Fatal("accepted unknown capture format")
	}
	binary.LittleEndian.PutUint32(header, 0xa1b2c3d4)
	record := make([]byte, 16)
	binary.LittleEndian.PutUint32(record[8:], 1_048_577)
	if _, _, err := copyCapture(&output, bytes.NewReader(append(header, record...))); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("oversized record was not rejected before reading: %v", err)
	}
}
