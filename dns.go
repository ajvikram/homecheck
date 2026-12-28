package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	typeA   = 1
	typePTR = 12
	typeTXT = 16
	typeSRV = 33
)

type record struct {
	name   string
	kind   uint16
	target string            // PTR and SRV
	text   map[string]string // TXT
	addr   netip.Addr        // A
}

func dnsQuery(id uint16, flags uint16, kind uint16, unicastReply bool, names ...string) []byte {
	msg := binary.BigEndian.AppendUint16(nil, id)
	msg = binary.BigEndian.AppendUint16(msg, flags)
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(names)))
	msg = append(msg, 0, 0, 0, 0, 0, 0)
	class := uint16(1)
	if unicastReply {
		class |= 0x8000
	}
	for _, name := range names {
		for label := range strings.SplitSeq(strings.TrimSuffix(name, "."), ".") {
			msg = append(msg, byte(len(label)))
			msg = append(msg, label...)
		}
		msg = append(msg, 0)
		msg = binary.BigEndian.AppendUint16(msg, kind)
		msg = binary.BigEndian.AppendUint16(msg, class)
	}
	return msg
}

var errBadDNS = errors.New("malformed DNS message")

func readName(msg []byte, at int) (string, int, error) {
	var labels []string
	end := -1
	for hops := 0; hops < 64; hops++ {
		if at >= len(msg) {
			return "", 0, errBadDNS
		}
		n := int(msg[at])
		switch {
		case n == 0:
			if end < 0 {
				end = at + 1
			}
			return strings.Join(labels, "."), end, nil
		case n&0xc0 == 0xc0:
			if at+1 >= len(msg) {
				return "", 0, errBadDNS
			}
			if end < 0 {
				end = at + 2
			}
			at = (n&0x3f)<<8 | int(msg[at+1])
		default:
			if n > 63 || at+1+n > len(msg) {
				return "", 0, errBadDNS
			}
			labels = append(labels, string(msg[at+1:at+1+n]))
			at += 1 + n
		}
	}
	return "", 0, errBadDNS
}

func parseDNS(msg []byte) ([]record, error) {
	if len(msg) < 12 {
		return nil, errBadDNS
	}
	questions := int(binary.BigEndian.Uint16(msg[4:]))
	answers := int(binary.BigEndian.Uint16(msg[6:])) + int(binary.BigEndian.Uint16(msg[8:])) + int(binary.BigEndian.Uint16(msg[10:]))
	at := 12
	for range questions {
		_, next, err := readName(msg, at)
		if err != nil {
			return nil, err
		}
		at = next + 4
	}
	var out []record
	for range answers {
		name, next, err := readName(msg, at)
		if err != nil || next+10 > len(msg) {
			return out, errBadDNS
		}
		r := record{name: name, kind: binary.BigEndian.Uint16(msg[next:])}
		start := next + 10
		end := start + int(binary.BigEndian.Uint16(msg[next+8:]))
		if end > len(msg) {
			return out, errBadDNS
		}
		switch r.kind {
		case typeA:
			if end-start == 4 {
				r.addr = netip.AddrFrom4([4]byte(msg[start:end]))
			}
		case typePTR:
			r.target, _, err = readName(msg, start)
		case typeSRV:
			if end-start < 7 {
				return out, errBadDNS
			}
			r.target, _, err = readName(msg, start+6)
		case typeTXT:
			r.text = map[string]string{}
			for i := start; i < end; i += 1 + int(msg[i]) {
				if i+1+int(msg[i]) > end {
					break
				}
				key, value, _ := strings.Cut(string(msg[i+1:i+1+int(msg[i])]), "=")
				r.text[strings.ToLower(key)] = clean(value)
			}
		}
		if err != nil {
			return out, err
		}
		out = append(out, r)
		at = end
	}
	return out, nil
}

func ask(server netip.AddrPort, name string, kind uint16) ([]record, error) {
	conn, err := net.DialTimeout("udp4", server.String(), time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	id := uint16(rand.Uint32())
	buf := make([]byte, 4096)
	for range 2 {
		if _, err = conn.Write(dnsQuery(id, 0x0100, kind, false, name)); err != nil {
			return nil, err
		}
		conn.SetReadDeadline(time.Now().Add(1200 * time.Millisecond))
		var n int
		if n, err = conn.Read(buf); err == nil && n >= 12 && binary.BigEndian.Uint16(buf) == id {
			return parseDNS(buf[:n])
		}
	}
	return nil, err
}

// routerNames asks the router what it calls each address. That covers devices
// that are asleep or never answer anyone else.
func routerNames(router netip.Addr, p netip.Prefix) map[netip.Addr]string {
	names := map[netip.Addr]string{}
	if _, err := ask(netip.AddrPortFrom(router, 53), reverseName(router), typePTR); err != nil {
		return names
	}
	var mu sync.Mutex
	each(hosts(p), 32, func(device netip.Addr) {
		records, _ := ask(netip.AddrPortFrom(router, 53), reverseName(device), typePTR)
		for _, r := range records {
			host, _, _ := strings.Cut(r.target, ".")
			if host = clean(host); r.kind == typePTR && host != "" {
				mu.Lock()
				names[device] = host
				mu.Unlock()
			}
		}
	})
	return names
}

func reverseName(a netip.Addr) string {
	b := a.As4()
	return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", b[3], b[2], b[1], b[0])
}

var wellKnownSites = []string{"www.google.com", "www.paypal.com", "www.microsoft.com"}

type NameCheck struct {
	Server   netip.Addr
	Answered bool
	Forged   []string // sites whose answer led to a machine that could not prove its identity
}

// checkNameServer follows a name server's answers and sees whether each site
// can show a valid certificate. A forged answer cannot.
func checkNameServer(server netip.Addr) NameCheck {
	result := NameCheck{Server: server}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, site := range wellKnownSites {
		wg.Go(func() {
			addr := firstAddress(server, site)
			if !addr.IsValid() {
				return
			}
			bad := wrongCertificate(site, addr)
			mu.Lock()
			defer mu.Unlock()
			result.Answered = true
			if bad {
				result.Forged = append(result.Forged, site+" was sent to "+addr.String())
			}
		})
	}
	wg.Wait()
	return result
}

func firstAddress(server netip.Addr, site string) netip.Addr {
	records, _ := ask(netip.AddrPortFrom(server, 53), site, typeA)
	for _, r := range records {
		if r.kind == typeA && r.addr.IsValid() {
			return r.addr
		}
	}
	return netip.Addr{}
}

func wrongCertificate(site string, addr netip.Addr) bool {
	d := &net.Dialer{Timeout: 3 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	conn, err := (&tls.Dialer{NetDialer: d, Config: &tls.Config{ServerName: site}}).DialContext(ctx, "tcp4", netip.AddrPortFrom(addr, 443).String())
	if err == nil {
		conn.Close()
		return false
	}
	var host x509.HostnameError
	var unknown x509.UnknownAuthorityError
	var verify *tls.CertificateVerificationError
	return errors.As(err, &host) || errors.As(err, &unknown) || errors.As(err, &verify)
}
