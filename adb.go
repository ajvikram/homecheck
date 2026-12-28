package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"time"
)

// Android's debugging protocol opens with a greeting. The reply alone shows
// whether the device lets strangers in, so nothing is ever run on it.
const (
	adbConnect = 0x4e584e43 // "CNXN"
	adbAuth    = 0x48545541 // "AUTH"
	adbTLS     = 0x534c5453 // "STLS"
)

type ADB struct {
	Port    int
	Open    bool // true when it accepted us without asking for approval
	Product string
	Model   string
	Device  string
}

func adbGreeting() []byte {
	payload := []byte("host::\x00")
	var sum uint32
	for _, b := range payload {
		sum += uint32(b)
	}
	msg := make([]byte, 0, 24+len(payload))
	for _, v := range []uint32{adbConnect, 0x01000000, 4096, uint32(len(payload)), sum, adbConnect ^ 0xffffffff} {
		msg = binary.LittleEndian.AppendUint32(msg, v)
	}
	return append(msg, payload...)
}

func checkADB(ctx context.Context, address string, port int) *ADB {
	d := net.Dialer{Timeout: dialWait}
	conn, err := d.DialContext(ctx, "tcp4", address)
	if err != nil {
		return nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(adbGreeting()); err != nil {
		return nil
	}
	header := make([]byte, 24)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil
	}
	command := binary.LittleEndian.Uint32(header)
	if binary.LittleEndian.Uint32(header[20:]) != command^0xffffffff {
		return nil
	}
	switch command {
	case adbAuth, adbTLS:
		return &ADB{Port: port}
	case adbConnect:
		banner := make([]byte, min(binary.LittleEndian.Uint32(header[12:]), 4096))
		n, _ := io.ReadFull(conn, banner)
		found := parseBanner(string(banner[:n]))
		found.Port, found.Open = port, true
		return found
	}
	return nil
}

func parseBanner(banner string) *ADB {
	found := &ADB{}
	_, props, _ := strings.Cut(banner, "::")
	for field := range strings.SplitSeq(props, ";") {
		key, value, _ := strings.Cut(field, "=")
		value = clean(value)
		switch key {
		case "ro.product.name":
			found.Product = value
		case "ro.product.model":
			found.Model = value
		case "ro.product.device":
			found.Device = value
		}
	}
	return found
}

// clean makes text sent by a device safe to show and store.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r == '\ufffd' {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	if r := []rune(strings.TrimSpace(s)); len(r) > 80 {
		return string(r[:80])
	} else {
		return string(r)
	}
}
