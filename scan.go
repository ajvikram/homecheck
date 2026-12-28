package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Device struct {
	IP       netip.Addr
	MAC      string `json:",omitempty"`
	Name     string
	Given    string `json:",omitempty"` // the name the person chose
	Title    string
	Kind     string
	Model    string `json:",omitempty"`
	Maker    string `json:",omitempty"`
	Services []string
	ADB      *ADB   `json:",omitempty"`
	Telnet   int    `json:",omitempty"`
	Camera   string `json:",omitempty"` // what its video service calls itself
	Quiet    bool   `json:",omitempty"` // known to the router, but silent when checked
	Router   bool   `json:",omitempty"`
	Self     bool   `json:",omitempty"`
	New      bool   `json:",omitempty"`
	Seen     time.Time
}

// Result is one network as it looked at one moment.
type Result struct {
	Label    string
	Range    netip.Prefix
	Gateway  netip.Addr
	RouterID string `json:",omitempty"`
	Scanned  time.Time
	Devices  []Device
	Doors    []PortMapping
	Names    []NameCheck
	Findings []Finding
	Unknown  []string `json:",omitempty"` // checks that could not be done
	Distant  bool     `json:",omitempty"` // seen from another network, through its router
	Hidden   bool     `json:",omitempty"` // the system kept its list of devices from us
	Met      map[string]bool
}

type progress func(step string, percent int)

// Some cheap TV boxes move the debugging port, so the known alternatives are
// tried too. A port only counts if it really speaks the protocol.
var (
	adbPorts    = []int{5555, 5858, 12108, 3222}
	telnetPorts = []int{23, 2323}
	alivePorts  = []int{5555, 23, 80}
)

const (
	sockets = 384
	// A lost first packet is resent after a second, so a shorter wait would
	// miss devices on weak Wi-Fi.
	dialWait = 2500 * time.Millisecond
)

func scanHere(ctx context.Context, n Network, report progress) *Result {
	report("Looking for devices", 8)
	r := &Result{Range: n.Prefix, Gateway: n.Gateway, Scanned: time.Now()}
	var macs map[netip.Addr]string
	var answered []netip.Addr
	var spoken, described map[netip.Addr]*Announcement
	var wg sync.WaitGroup
	wg.Go(func() { macs = wakeAndList(n) })
	wg.Go(func() { answered = knock(ctx, n.Prefix) })
	wg.Go(func() { spoken = listenMDNS(n, 4*time.Second) })
	wg.Go(func() { described, r.Doors = searchUPnP(n, 4*time.Second) })
	var called map[netip.Addr]string
	wg.Go(func() { called = routerNames(n.Gateway, n.Prefix) })
	var names sync.WaitGroup
	names.Go(func() { r.Names = checkNameServers(dnsServers(n)) })
	wg.Wait()

	r.RouterID = macs[n.Gateway]
	r.Hidden = len(macs) == 0
	alive := map[netip.Addr]bool{n.Self: true, n.Gateway: true}
	for a := range macs {
		if n.Prefix.Contains(a) {
			alive[a] = true
		}
	}
	for _, a := range answered {
		alive[a] = true
	}
	for a := range spoken {
		if n.Prefix.Contains(a) {
			alive[a] = true
		}
	}
	for a := range described {
		alive[a] = true
	}
	report("Testing each device", 45)
	for a := range alive {
		d := Device{IP: a, MAC: macs[a], Self: a == n.Self, Router: a == n.Gateway, Seen: r.Scanned}
		d.introduce(described[a])
		d.introduce(spoken[a])
		r.Devices = append(r.Devices, d)
	}
	r.addNamed(called)
	examine(ctx, r)
	report("Checking your router's address book", 85)
	names.Wait()
	r.noteGaps(described)
	return r
}

// scanUpstream checks a home router that sits in front of this one. Broadcasts
// do not cross routers, so devices there are found by knocking on ports.
func scanUpstream(ctx context.Context, p netip.Prefix, gateway netip.Addr, report progress) *Result {
	report("Checking the network behind your main router", 88)
	r := &Result{Range: p, Gateway: gateway, Scanned: time.Now(), Distant: true}
	found := knock(ctx, p)
	if !slices.Contains(found, gateway) {
		found = append(found, gateway)
	}
	for _, a := range found {
		r.Devices = append(r.Devices, Device{IP: a, Router: a == gateway, Seen: r.Scanned})
	}
	r.addNamed(routerNames(gateway, p))
	examine(ctx, r)
	return r
}

func (r *Result) noteGaps(described map[netip.Addr]*Announcement) {
	shares := false
	for _, a := range described {
		shares = shares || slices.Contains(a.Services, "upnp:InternetGatewayDevice")
	}
	if !shares {
		r.Unknown = append(r.Unknown, "Your router doesn't share its list of doors open to the internet. Look for port forwarding in its app or settings.")
	}
	if !slices.ContainsFunc(r.Names, func(n NameCheck) bool { return n.Answered }) {
		r.Unknown = append(r.Unknown, "The network's address book didn't answer, so the fake-site check could not run.")
	}
}

func (r *Result) addNamed(names map[netip.Addr]string) {
	for i := range r.Devices {
		d := &r.Devices[i]
		if d.Name == "" {
			d.Name = names[d.IP]
		}
		delete(names, d.IP)
	}
	for a, name := range names {
		r.Devices = append(r.Devices, Device{IP: a, Name: name, Quiet: true, Seen: r.Scanned})
	}
}

func examine(ctx context.Context, r *Result) {
	slices.SortFunc(r.Devices, func(a, b Device) int { return a.IP.Compare(b.IP) })
	index := make([]int, len(r.Devices))
	for i := range index {
		index[i] = i
	}
	each(index, sockets/8, func(i int) {
		d := &r.Devices[i]
		var wg sync.WaitGroup
		var mu sync.Mutex
		for _, port := range adbPorts {
			wg.Go(func() {
				if found := checkADB(ctx, join(d.IP, port), port); found != nil {
					mu.Lock()
					defer mu.Unlock()
					if d.ADB == nil || found.Open {
						d.ADB = found
					}
				}
			})
		}
		for _, port := range telnetPorts {
			wg.Go(func() {
				if speaksTelnet(ctx, join(d.IP, port)) {
					mu.Lock()
					defer mu.Unlock()
					d.Telnet = port
				}
			})
		}
		wg.Go(func() { d.Camera = videoServer(ctx, join(d.IP, 554)) })
		wg.Wait()
		if d.ADB != nil && d.Model == "" {
			d.Model = d.ADB.Model
		}
		d.Kind = d.guessKind()
	})
}

func each[T any](items []T, limit int, do func(T)) {
	slots := make(chan struct{}, limit)
	var wg sync.WaitGroup
	for _, item := range items {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			do(item)
		})
	}
	wg.Wait()
}

func join(a netip.Addr, port int) string {
	return net.JoinHostPort(a.String(), strconv.Itoa(port))
}

// knock tries every address, because some systems hide the list of devices
// from apps. A refusal is an answer too: somebody lives there.
func knock(ctx context.Context, p netip.Prefix) []netip.Addr {
	var mu sync.Mutex
	var found []netip.Addr
	each(hosts(p), sockets/len(alivePorts), func(a netip.Addr) {
		if answers(ctx, a) {
			mu.Lock()
			defer mu.Unlock()
			found = append(found, a)
		}
	})
	return found
}

// wakeAndList sends a stray packet to every address. The system then has to
// ask who owns each one, and the answers are the list of devices.
func wakeAndList(n Network) map[netip.Addr]string {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: n.Self.AsSlice()})
	if err != nil {
		return arpTable()
	}
	defer conn.Close()
	for range 2 {
		known := arpTable()
		for i, a := range hosts(n.Prefix) {
			if known[a] == "" {
				conn.WriteToUDPAddrPort([]byte{0}, netip.AddrPortFrom(a, 9))
			}
			if i%32 == 31 {
				time.Sleep(10 * time.Millisecond)
			}
		}
		time.Sleep(1300 * time.Millisecond)
	}
	return arpTable()
}

// windowsRefused is what Windows reports in place of ECONNREFUSED.
const windowsRefused = syscall.Errno(10061)

func answers(ctx context.Context, a netip.Addr) bool {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	reply := make(chan bool, len(alivePorts))
	for _, port := range alivePorts {
		go func() {
			conn, err := (&net.Dialer{Timeout: dialWait}).DialContext(ctx, "tcp4", join(a, port))
			if err == nil {
				conn.Close()
			}
			reply <- err == nil || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, windowsRefused)
		}()
	}
	for range alivePorts {
		if <-reply {
			return true
		}
	}
	return false
}

func speaksTelnet(ctx context.Context, address string) bool {
	conn, err := (&net.Dialer{Timeout: dialWait}).DialContext(ctx, "tcp4", address)
	if err != nil {
		return false
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(2500 * time.Millisecond))
	buf := make([]byte, 256)
	n, _ := conn.Read(buf)
	text := strings.ToLower(string(buf[:n]))
	const negotiate = 0xff
	return n > 0 && (buf[0] == negotiate || strings.Contains(text, "login") || strings.Contains(text, "password"))
}

// videoServer asks a camera's video service what software it is. It does not
// ask for any picture.
func videoServer(ctx context.Context, address string) string {
	conn, err := (&net.Dialer{Timeout: dialWait}).DialContext(ctx, "tcp4", address)
	if err != nil {
		return ""
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	fmt.Fprintf(conn, "OPTIONS rtsp://%s/ RTSP/1.0\r\nCSeq: 1\r\n\r\n", address)
	reply := bufio.NewScanner(io.LimitReader(conn, 4096))
	if !reply.Scan() || !strings.HasPrefix(reply.Text(), "RTSP/") {
		return ""
	}
	for reply.Scan() && reply.Text() != "" {
		if key, value, _ := strings.Cut(reply.Text(), ":"); strings.EqualFold(key, "Server") {
			return clean(value)
		}
	}
	return "unnamed video service"
}

func checkNameServers(servers []netip.Addr) []NameCheck {
	out := make([]NameCheck, len(servers))
	var wg sync.WaitGroup
	for i, s := range servers {
		wg.Go(func() { out[i] = checkNameServer(s) })
	}
	wg.Wait()
	return out
}

func (d *Device) introduce(a *Announcement) {
	if a == nil {
		return
	}
	if a.Name != "" {
		d.Name = a.Name
	}
	if a.Model != "" {
		d.Model = a.Model
	}
	if a.Maker != "" {
		d.Maker = a.Maker
	}
	d.Services = append(d.Services, a.Services...)
}

func (d *Device) guessKind() string {
	has := func(names ...string) bool {
		return slices.ContainsFunc(names, func(s string) bool { return slices.Contains(d.Services, s) })
	}
	says := func(words ...string) bool {
		text := strings.ToLower(d.Name + " " + d.Model + " " + d.Maker)
		return slices.ContainsFunc(words, func(w string) bool { return strings.Contains(text, w) })
	}
	if _, kind := plainName(d.Name); kind != "" && !d.Router && !d.Self {
		return kind
	}
	switch {
	case d.Router:
		return "Router"
	case d.Self:
		return "This computer"
	case d.ADB != nil && d.ADB.Open:
		return "Android device"
	case has("_ipp._tcp", "_printer._tcp", "_pdl-datastream._tcp") || says("printer", "laserjet", "officejet"):
		return "Printer"
	case has("_home-assistant._tcp"):
		return "Home Assistant"
	case has("_androidtvremote2._tcp", "_amzn-wplay._tcp") || says("tv", "roku", "chromecast", "bravia"):
		return "TV or streaming box"
	case has("_googlecast._tcp", "_sonos._tcp", "_spotify-connect._tcp") || says("speaker", "homepod", "echo", "nest mini", "google home"):
		return "Speaker or display"
	case says("iphone", "ipad", "pixel", "galaxy", "android"):
		return "Phone or tablet"
	case says("watch"):
		return "Watch"
	case d.Camera != "" || says("camera", "doorbell", "cam ", "blink"):
		return "Camera"
	case has("_hap._tcp", "_matter._tcp", "_meshcop._udp") || says("esp_", "esp-", "plug", "rda59xx", "tasmota", "shelly", "thermostat"):
		return "Smart home device"
	case has("_ssh._tcp", "_smb._tcp", "_rfb._tcp", "_workstation._tcp", "_companion-link._tcp", "_nvstream._tcp") || says("macbook", "imac", "mac-", "desktop", "laptop"):
		return "Computer"
	}
	return ""
}

// privateMAC reports an address the device made up to protect its privacy.
func privateMAC(mac string) bool {
	return len(mac) > 1 && strings.ContainsRune("26ae", rune(mac[1]))
}
