package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// Network is the one the computer is joined to right now.
type Network struct {
	Interface string
	Self      netip.Addr
	Prefix    netip.Prefix
	Gateway   netip.Addr
}

var errVPN = errors.New("a VPN is carrying all your traffic, so your home devices are hidden. Pause it and scan again")

func run(timeout time.Duration, name string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, _ := exec.CommandContext(ctx, name, args...).Output()
	return string(out)
}

func currentNetwork() (Network, error) {
	gateway, err := defaultGateway()
	if err != nil {
		return Network{}, err
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return Network{}, err
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagPointToPoint != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			prefix, err := netip.ParsePrefix(a.String())
			if err != nil || !prefix.Addr().Is4() || !prefix.Contains(gateway) {
				continue
			}
			return Network{ifc.Name, prefix.Addr(), scanRange(prefix), gateway}, nil
		}
	}
	return Network{}, errVPN
}

// scanRange caps the scan at 1,022 addresses, centred on this computer.
func scanRange(p netip.Prefix) netip.Prefix {
	bits := max(p.Bits(), 22)
	return netip.PrefixFrom(p.Addr(), bits).Masked()
}

var (
	macGateway     = regexp.MustCompile(`gateway:\s+(\d+\.\d+\.\d+\.\d+)`)
	windowsGateway = regexp.MustCompile(`0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)`)
	linuxGateway   = regexp.MustCompile(`default via (\d+\.\d+\.\d+\.\d+)`)
)

func defaultGateway() (netip.Addr, error) {
	var text string
	var pattern *regexp.Regexp
	switch runtime.GOOS {
	case "darwin":
		text, pattern = run(3*time.Second, "route", "-n", "get", "default"), macGateway
	case "windows":
		text, pattern = run(5*time.Second, "route", "print", "-4", "0.0.0.0"), windowsGateway
	default:
		text, pattern = run(3*time.Second, "ip", "-4", "route", "show", "default"), linuxGateway
	}
	m := pattern.FindStringSubmatch(text)
	if m == nil {
		if strings.Contains(text, "interface: utun") {
			return netip.Addr{}, errVPN
		}
		return netip.Addr{}, errors.New("no home network found. Join your Wi-Fi and scan again")
	}
	return netip.ParseAddr(m[1])
}

var hopAddress = regexp.MustCompile(`(?m)^\s*2\s.*?(\d+\.\d+\.\d+\.\d+)`)

// secondHop returns the router behind this one, if there is one.
func secondHop() netip.Addr {
	const target = "1.1.1.1"
	var text string
	if runtime.GOOS == "windows" {
		text = run(6*time.Second, "tracert", "-d", "-h", "2", "-w", "800", target)
	} else {
		text = run(6*time.Second, "traceroute", "-n", "-m", "2", "-q", "1", "-w", "1", target)
	}
	m := hopAddress.FindStringSubmatch(text)
	if m == nil {
		return netip.Addr{}
	}
	addr, _ := netip.ParseAddr(m[1])
	return addr
}

// upstreamHome decides whether the second hop looks like another home router.
// Internet providers use private addresses too, and their network must never be
// scanned, so only the two addresses home routers use by default count.
func upstreamHome(hop netip.Addr, here netip.Prefix) (netip.Prefix, bool) {
	if !hop.Is4() || !hop.IsPrivate() || here.Contains(hop) {
		return netip.Prefix{}, false
	}
	if last := hop.As4()[3]; last != 1 && last != 254 {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(hop, 24).Masked(), true
}

func hosts(p netip.Prefix) []netip.Addr {
	var out []netip.Addr
	for a := p.Masked().Addr().Next(); p.Contains(a) && p.Contains(a.Next()); a = a.Next() {
		out = append(out, a)
	}
	return out
}

var arpLine = regexp.MustCompile(`(\d+\.\d+\.\d+\.\d+)\)?\s+(?:at\s+)?(?:0x\d+\s+0x\d+\s+)?((?:[0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2})`)

func arpTable() map[netip.Addr]string {
	var text string
	if runtime.GOOS == "linux" {
		b, _ := os.ReadFile("/proc/net/arp")
		text = string(b)
	} else if runtime.GOOS == "windows" {
		text = run(5*time.Second, "arp", "-a")
	} else {
		text = run(5*time.Second, "arp", "-an")
	}
	return parseARP(text)
}

func parseARP(text string) map[netip.Addr]string {
	table := map[netip.Addr]string{}
	for _, m := range arpLine.FindAllStringSubmatch(text, -1) {
		addr, err := netip.ParseAddr(m[1])
		mac := normalMAC(m[2])
		if err != nil || addr.IsMulticast() || mac == "" || mac == "ff:ff:ff:ff:ff:ff" || mac == "00:00:00:00:00:00" {
			continue
		}
		table[addr] = mac
	}
	return table
}

func normalMAC(s string) string {
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == ':' || r == '-' })
	if len(parts) != 6 {
		return ""
	}
	for i, p := range parts {
		if len(p) == 1 {
			p = "0" + p
		}
		parts[i] = strings.ToLower(p)
	}
	return strings.Join(parts, ":")
}

// dnsServers lists the name servers the router handed to this computer.
func dnsServers(n Network) []netip.Addr {
	var text string
	switch runtime.GOOS {
	case "darwin":
		text = run(3*time.Second, "ipconfig", "getpacket", n.Interface)
		if i := strings.Index(text, "domain_name_server"); i >= 0 {
			text, _, _ = strings.Cut(text[i:], "\n")
		} else {
			text = ""
		}
	case "windows":
		text = run(8*time.Second, "powershell", "-NoProfile", "-Command",
			"(Get-DnsClientServerAddress -AddressFamily IPv4 -InterfaceAlias '"+strings.ReplaceAll(n.Interface, "'", "''")+"').ServerAddresses")
	default:
		text = run(3*time.Second, "resolvectl", "dns", n.Interface)
		if text == "" {
			b, _ := os.ReadFile("/etc/resolv.conf")
			text = string(b)
		}
	}
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, s := range regexp.MustCompile(`\d+\.\d+\.\d+\.\d+`).FindAllString(text, 6) {
		if a, err := netip.ParseAddr(s); err == nil && !a.IsLoopback() && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		out = append(out, n.Gateway)
	}
	return out
}
