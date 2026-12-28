package main

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

var services = []string{
	"_services._dns-sd._udp", "_googlecast._tcp", "_androidtvremote2._tcp", "_airplay._tcp", "_raop._tcp",
	"_companion-link._tcp", "_hap._tcp", "_matter._tcp", "_home-assistant._tcp", "_amzn-wplay._tcp",
	"_spotify-connect._tcp", "_sonos._tcp", "_ipp._tcp", "_printer._tcp", "_pdl-datastream._tcp",
	"_smb._tcp", "_adisk._tcp", "_ssh._tcp", "_rfb._tcp", "_http._tcp", "_workstation._tcp",
	"_adb._tcp", "_adb-tls-connect._tcp", "_nvstream._tcp", "_device-info._tcp", "_meshcop._udp",
}

// Announcement is what a device says about itself.
type Announcement struct {
	Name     string
	Model    string
	Maker    string
	Services []string
}

func listenMDNS(n Network, wait time.Duration) map[netip.Addr]*Announcement {
	ifc, err := net.InterfaceByName(n.Interface)
	if err != nil {
		return nil
	}
	group := &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
	var mu sync.Mutex
	heard := map[netip.Addr][]record{}
	var wg sync.WaitGroup
	listen := func(conn *net.UDPConn, unicast bool) {
		defer conn.Close()
		var names []string
		for _, s := range services {
			names = append(names, s+".local")
		}
		for i := 0; i < len(names); i += 9 {
			conn.WriteToUDP(dnsQuery(0, 0, typePTR, unicast, names[i:min(i+9, len(names))]...), group)
		}
		conn.SetReadDeadline(time.Now().Add(wait))
		buf := make([]byte, 9000)
		for {
			size, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			records, _ := parseDNS(buf[:size])
			addr := from.Addr().Unmap()
			if !n.Prefix.Contains(addr) {
				continue
			}
			mu.Lock()
			heard[addr] = append(heard[addr], records...)
			mu.Unlock()
		}
	}
	if conn, err := net.ListenMulticastUDP("udp4", ifc, group); err == nil {
		wg.Go(func() { listen(conn, false) })
	}
	if conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: n.Self.AsSlice()}); err == nil {
		wg.Go(func() { listen(conn, true) })
	}
	wg.Wait()
	return readAnnouncements(heard)
}

func readAnnouncements(heard map[netip.Addr][]record) map[netip.Addr]*Announcement {
	address := map[string]netip.Addr{}
	host := map[string]string{}
	for _, records := range heard {
		for _, r := range records {
			switch r.kind {
			case typeA:
				address[r.name] = r.addr
			case typeSRV:
				host[r.name] = r.target
			}
		}
	}
	out := map[netip.Addr]*Announcement{}
	for from, records := range heard {
		for _, r := range records {
			if r.kind != typeSRV && r.kind != typeTXT {
				continue
			}
			instance, service := splitInstance(r.name)
			if service == "" {
				continue
			}
			// A sleeping device's messages can be sent by another one, so
			// follow the record to its owner before trusting the sender.
			owner := from
			if a, ok := address[host[r.name]]; ok {
				owner = a
			}
			a := out[owner]
			if a == nil {
				a = &Announcement{}
				out[owner] = a
			}
			a.add(service)
			name := instance
			if service == "_raop._tcp" {
				_, name, _ = strings.Cut(instance, "@")
			}
			if fn := r.text["fn"]; fn != "" {
				name = fn
			}
			if better(service, name, a.Name) {
				a.Name = name
			}
			for _, key := range []string{"md", "model", "am", "ty"} {
				if v := r.text[key]; v != "" && a.Model == "" {
					a.Model = v
				}
			}
			if v := r.text["manufacturer"]; v != "" {
				a.Maker = v
			}
		}
	}
	return out
}

func (a *Announcement) add(service string) {
	for _, s := range a.Services {
		if s == service {
			return
		}
	}
	a.Services = append(a.Services, service)
}

// better prefers names people chose over the codes some services use.
func better(service, name, current string) bool {
	switch service {
	case "_matter._tcp", "_meshcop._udp", "_spotify-connect._tcp", "_amzn-wplay._tcp", "_device-info._tcp":
		return current == "" && strings.Contains(name, " ")
	case "_googlecast._tcp", "_airplay._tcp":
		return name != ""
	}
	return current == "" && name != ""
}

func splitInstance(name string) (instance, service string) {
	name = strings.TrimSuffix(name, ".local")
	i := strings.LastIndex(name, "._")
	if i < 0 {
		return "", ""
	}
	if j := strings.LastIndex(name[:i], "._"); j > 0 {
		return clean(name[:j]), name[j+1:]
	}
	return "", ""
}

// PortMapping is a door in the router that lets the internet reach a device.
type PortMapping struct {
	Outside  int
	Inside   int
	Device   netip.Addr
	Protocol string
	Reason   string
}

type upnpDevice struct {
	Name     string        `xml:"friendlyName"`
	Maker    string        `xml:"manufacturer"`
	Model    string        `xml:"modelName"`
	Type     string        `xml:"deviceType"`
	Services []upnpService `xml:"serviceList>service"`
	Children []upnpDevice  `xml:"deviceList>device"`
}

type upnpService struct {
	Type    string `xml:"serviceType"`
	Control string `xml:"controlURL"`
}

// Every address used here comes from a device, so a request may only go back
// to the device that gave it.
var lanClient = &http.Client{
	Timeout:       3 * time.Second,
	Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func pinned(raw string, owner netip.Addr) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" || u.Hostname() != owner.String() {
		return nil, errors.New("address points somewhere else")
	}
	return u, nil
}

func searchUPnP(n Network, wait time.Duration) (map[netip.Addr]*Announcement, []PortMapping) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: n.Self.AsSlice()})
	if err != nil {
		return nil, nil
	}
	defer conn.Close()
	for _, target := range []string{"ssdp:all", "upnp:rootdevice", "urn:schemas-upnp-org:device:InternetGatewayDevice:1"} {
		fmt.Fprintf(writerTo{conn}, "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: %s\r\n\r\n", target)
	}
	conn.SetReadDeadline(time.Now().Add(wait))
	locations := map[string]netip.Addr{}
	buf := make([]byte, 4096)
	for len(locations) < 200 {
		size, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			break
		}
		resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(buf[:size])), nil)
		if err != nil {
			continue
		}
		addr := from.Addr().Unmap()
		if n.Prefix.Contains(addr) {
			locations[resp.Header.Get("Location")] = addr
		}
	}
	found := map[netip.Addr]*Announcement{}
	var doors []PortMapping
	var mu sync.Mutex
	var wg sync.WaitGroup
	for location, owner := range locations {
		wg.Go(func() {
			a, mappings := describe(location, owner)
			mu.Lock()
			defer mu.Unlock()
			if a != nil && (found[owner] == nil || found[owner].Name == "") {
				found[owner] = a
			}
			doors = append(doors, mappings...)
		})
	}
	wg.Wait()
	return found, doors
}

type writerTo struct{ conn *net.UDPConn }

func (w writerTo) Write(b []byte) (int, error) {
	return w.conn.WriteToUDP(b, &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900})
}

func describe(location string, owner netip.Addr) (*Announcement, []PortMapping) {
	u, err := pinned(location, owner)
	if err != nil {
		return nil, nil
	}
	resp, err := lanClient.Get(u.String())
	if err != nil {
		return nil, nil
	}
	defer resp.Body.Close()
	var doc struct {
		Device upnpDevice `xml:"device"`
	}
	if xml.NewDecoder(io.LimitReader(resp.Body, 512<<10)).Decode(&doc) != nil {
		return nil, nil
	}
	d := doc.Device
	a := &Announcement{Name: clean(d.Name), Maker: clean(d.Maker), Model: clean(d.Model)}
	if parts := strings.Split(d.Type, ":"); len(parts) > 2 {
		a.add("upnp:" + clean(parts[len(parts)-2]))
	}
	return a, readDoors(u, owner, d)
}

func readDoors(base *url.URL, owner netip.Addr, d upnpDevice) []PortMapping {
	var out []PortMapping
	for _, s := range d.Services {
		if !strings.Contains(s.Type, ":WANIPConnection:") && !strings.Contains(s.Type, ":WANPPPConnection:") {
			continue
		}
		control, err := base.Parse(s.Control)
		if err != nil {
			continue
		}
		if _, err := pinned(control.String(), owner); err != nil {
			continue
		}
		for i := range 64 {
			m, ok := readDoor(control.String(), s.Type, i)
			if !ok {
				break
			}
			out = append(out, m)
		}
	}
	for _, child := range d.Children {
		out = append(out, readDoors(base, owner, child)...)
	}
	return out
}

func readDoor(control, service string, index int) (PortMapping, bool) {
	const action = "GetGenericPortMappingEntry"
	var name bytes.Buffer
	xml.EscapeText(&name, []byte(service))
	body := fmt.Sprintf(`<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:%s xmlns:u="%s"><NewPortMappingIndex>%d</NewPortMappingIndex></u:%s></s:Body></s:Envelope>`, action, name.String(), index, action)
	req, err := http.NewRequest("POST", control, strings.NewReader(body))
	if err != nil {
		return PortMapping{}, false
	}
	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("SOAPAction", `"`+service+"#"+action+`"`)
	resp, err := lanClient.Do(req)
	if err != nil {
		return PortMapping{}, false
	}
	defer resp.Body.Close()
	var reply struct {
		Entry struct {
			Outside  int    `xml:"NewExternalPort"`
			Inside   int    `xml:"NewInternalPort"`
			Device   string `xml:"NewInternalClient"`
			Protocol string `xml:"NewProtocol"`
			Reason   string `xml:"NewPortMappingDescription"`
		} `xml:"Body>GetGenericPortMappingEntryResponse"`
	}
	if resp.StatusCode != http.StatusOK || xml.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&reply) != nil {
		return PortMapping{}, false
	}
	e := reply.Entry
	device, err := netip.ParseAddr(strings.TrimSpace(e.Device))
	if err != nil {
		return PortMapping{}, false
	}
	return PortMapping{e.Outside, e.Inside, device, clean(e.Protocol), clean(e.Reason)}, true
}
