package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var loopback = netip.MustParseAddr("127.0.0.1")

// device starts a fake one that gives every visitor the same reply.
func device(t *testing.T, reply []byte, listenFirst bool) (address string, port int) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if listenFirst {
					conn.Read(make([]byte, 64))
				}
				conn.Write(reply)
				io.Copy(io.Discard, conn)
			}()
		}
	}()
	return l.Addr().String(), l.Addr().(*net.TCPAddr).Port
}

func adbReply(command uint32, banner string, claimed int) []byte {
	var b []byte
	for _, v := range []uint32{command, 0x01000000, 4096, uint32(claimed), 0, command ^ 0xffffffff} {
		b = binary.LittleEndian.AppendUint32(b, v)
	}
	return append(b, banner...)
}

const tvBox = "device::ro.product.name=rk322x_box;ro.product.model=MXQ-4K <img src=x onerror=alert(1)>;ro.product.device=rk322x_box;features=cmd"

func TestADB(t *testing.T) {
	cases := []struct {
		name  string
		reply []byte
		found bool
		open  bool
	}{
		{"lets strangers in", adbReply(adbConnect, tvBox, len(tvBox)), true, true},
		{"asks for approval", adbReply(adbAuth, "", 0), true, false},
		{"wants encryption", adbReply(adbTLS, "", 0), true, false},
		{"is a web server", []byte("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"), false, false},
		{"only looks like Android", append([]byte("CNXN"), make([]byte, 60)...), false, false},
		{"says nothing", nil, false, false},
		{"claims a huge banner", adbReply(adbConnect, tvBox, 1<<31), true, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			address, port := device(t, c.reply, true)
			got := checkADB(t.Context(), address, port)
			if (got != nil) != c.found || (got != nil && got.Open != c.open) {
				t.Fatalf("got %+v", got)
			}
			if c.open && got.Device != "rk322x_box" {
				t.Errorf("device name = %q", got.Device)
			}
		})
	}
}

func TestTelnet(t *testing.T) {
	for reply, want := range map[string]bool{
		"\xff\xfd\x18\xff\xfd\x20":       true,
		"BusyBox v1.12\r\nrouter login:": true,
		"SSH-2.0-OpenSSH_9.6\r\n":        false,
		"":                               false,
	} {
		address, _ := device(t, []byte(reply), false)
		if got := speaksTelnet(t.Context(), address); got != want {
			t.Errorf("%q: got %v", reply, got)
		}
	}
}

func TestRefusalMeansSomebodyIsThere(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	old := alivePorts
	alivePorts = []int{l.Addr().(*net.TCPAddr).Port}
	t.Cleanup(func() { alivePorts = old })
	l.Close()
	if !answers(t.Context(), loopback) {
		t.Error("a device that refused the connection was treated as absent")
	}
}

func TestCamera(t *testing.T) {
	for reply, want := range map[string]string{
		"RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: Hipcam RealServer/V1.0\r\n\r\n": "Hipcam RealServer/V1.0",
		"RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n":                                   "unnamed video service",
		"HTTP/1.1 200 OK\r\nServer: Hipcam\r\n\r\n":                            "",
		"": "",
	} {
		address, _ := device(t, []byte(reply), true)
		if got := videoServer(t.Context(), address); got != want {
			t.Errorf("%q: got %q", reply, got)
		}
	}
	r := &Result{Devices: []Device{{IP: loopback, Name: "Driveway", Camera: "Hipcam RealServer/V1.0"}, {IP: loopback, Name: "Good", Camera: "Other/2.0"}}}
	if f := judge(r, nil); len(f) != 1 || f[0].Level != "fix" || !strings.Contains(f[0].Title, "Driveway") {
		t.Errorf("got %+v", f)
	}
}

func TestInfectedBoxIsNamedAndProved(t *testing.T) {
	_, port := device(t, adbReply(adbConnect, tvBox, len(tvBox)), true)
	old := adbPorts
	adbPorts = []int{port}
	t.Cleanup(func() { adbPorts = old })

	r := &Result{Devices: []Device{{IP: loopback}}}
	examine(t.Context(), r)
	list := knownBad{}
	list.read(strings.NewReader("Product Device,Count,Percentage\nrk322x_box,1186400,26.76%\nrare,3,0.00%\n"))
	found := judge(r, list)
	if len(found) != 1 || found[0].Level != "act" {
		t.Fatalf("findings: %+v", found)
	}
	proof := strings.Join(found[0].Proof, " ")
	for _, want := range []string{"no password", "rk322x_box", "1,186,400"} {
		if !strings.Contains(proof, want) {
			t.Errorf("proof lacks %q: %s", want, proof)
		}
	}
	if _, n := list.find(&ADB{Device: "rare"}); n != 0 {
		t.Error("a name seen three times counted as evidence")
	}

	plain := judge(r, nil)[0]
	if strings.Contains(plain.Meaning, "infected") {
		t.Error("an open door alone was called an infection")
	}
}

func TestProviderNetworkIsNeverScanned(t *testing.T) {
	mesh := netip.MustParsePrefix("192.168.86.0/24")
	main := netip.MustParsePrefix("10.0.0.0/24")
	cases := []struct {
		hop  string
		here netip.Prefix
		want bool
	}{
		{"10.0.0.1", mesh, true},
		{"192.168.1.254", mesh, true},
		{"10.20.30.250", main, false},
		{"100.64.0.1", main, false},
		{"203.0.113.21", main, false},
		{"10.0.0.1", main, false},
	}
	for _, c := range cases {
		if _, got := upstreamHome(netip.MustParseAddr(c.hop), c.here); got != c.want {
			t.Errorf("%s from %s: got %v", c.hop, c.here, got)
		}
	}
	if _, ok := upstreamHome(netip.Addr{}, main); ok {
		t.Error("no second hop was treated as a router")
	}
}

func TestAddresses(t *testing.T) {
	mac := parseARP("? (10.0.0.1) at a0:b:c:1:2:3 on en0 ifscope [ethernet]\n? (10.0.0.9) at (incomplete) on en0\n? (224.0.0.251) at 1:0:5e:0:0:fb on en0\n")
	windows := parseARP("  192.168.1.1           a0-0b-0c-01-02-03     dynamic\n  192.168.1.255         ff-ff-ff-ff-ff-ff     static\n")
	linux := parseARP("IP address HW type Flags HW address Mask Device\n192.168.1.1      0x1         0x2         a0:0b:0c:01:02:03     *        eth0\n192.168.1.7      0x1         0x0         00:00:00:00:00:00     *        eth0\n")
	for name, table := range map[string]map[netip.Addr]string{"mac": mac, "windows": windows, "linux": linux} {
		if len(table) != 1 {
			t.Errorf("%s: %v", name, table)
		}
		for _, m := range table {
			if m != "a0:0b:0c:01:02:03" {
				t.Errorf("%s: %s", name, m)
			}
		}
	}
	if n := len(hosts(netip.MustParsePrefix("10.0.0.0/24"))); n != 254 {
		t.Errorf("a /24 has %d hosts", n)
	}
	if p := scanRange(netip.MustParsePrefix("10.1.2.3/8")); p.String() != "10.1.0.0/22" {
		t.Errorf("a huge network became %s", p)
	}
}

func answer(name string, kind uint16, data []byte) []byte {
	q := dnsQuery(0, 0x8400, kind, false, name)
	b := q[12:]
	b = append(b, 0, 0, 0, 60)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	return append(b, data...)
}

func reply(answers ...[]byte) []byte {
	head := []byte{0, 0, 0x84, 0, 0, 0, 0, byte(len(answers)), 0, 0, 0, 0}
	return append(head, bytes.Join(answers, nil)...)
}

func encodeName(name string) []byte {
	q := dnsQuery(0, 0, typeA, false, name)
	return q[12 : len(q)-4]
}

func TestSleepingDeviceIsNotBlamedOnItsProxy(t *testing.T) {
	srv := append([]byte{0, 0, 0, 0, 0x1f, 0x49}, encodeName("tv.local")...)
	msg := reply(
		answer("abc123._googlecast._tcp.local", typeSRV, srv),
		answer("abc123._googlecast._tcp.local", typeTXT, []byte("\x0efn=Bedroom Box\x05md=X1")),
		answer("tv.local", typeA, []byte{10, 0, 0, 40}),
	)
	records, err := parseDNS(msg)
	if err != nil {
		t.Fatal(err)
	}
	proxy, tv := netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("10.0.0.40")
	got := readAnnouncements(map[netip.Addr][]record{proxy: records})
	if got[proxy] != nil || got[tv] == nil || got[tv].Name != "Bedroom Box" || got[tv].Model != "X1" {
		t.Fatalf("got %+v", got)
	}
}

func FuzzDNS(f *testing.F) {
	f.Add(reply(answer("a._http._tcp.local", typeTXT, []byte("\x03a=b"))))
	f.Add([]byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1})
	f.Fuzz(func(t *testing.T, msg []byte) {
		records, _ := parseDNS(msg)
		readAnnouncements(map[netip.Addr][]record{loopback: records})
		parseBanner(string(msg))
		parseARP(string(msg))
	})
}

const gatewayXML = `<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device>
<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><friendlyName>Home Router</friendlyName><manufacturer>Acme</manufacturer>
<deviceList><device><deviceList><device><serviceList><service>
<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>%s</controlURL>
</service></serviceList></device></deviceList></device></deviceList></device></root>`

func router(t *testing.T, control string) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /desc.xml", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, gatewayXML, control) })
	mux.HandleFunc("POST /control", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(b), "<NewPortMappingIndex>0<") {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		fmt.Fprint(w, `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:GetGenericPortMappingEntryResponse xmlns:u="x"><NewExternalPort>40000</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>5555</NewInternalPort><NewInternalClient>10.0.0.40</NewInternalClient><NewPortMappingDescription>tv</NewPortMappingDescription></u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>`)
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

func TestRouterDoors(t *testing.T) {
	s := router(t, "/control")
	a, doors := describe(s.URL+"/desc.xml", loopback)
	if a == nil || a.Name != "Home Router" || len(doors) != 1 {
		t.Fatalf("got %+v, %+v", a, doors)
	}
	if f := judgeDoor(doors[0], Device{Name: "Bedroom Box"}); f.Level != "act" || !strings.Contains(f.Title, "Bedroom Box") {
		t.Errorf("debugging open to the internet was judged %+v", f)
	}
	if f := judgeDoor(PortMapping{Inside: 41641, Outside: 41641, Protocol: "UDP", Device: loopback}, Device{Self: true}); f.Level != "look" {
		t.Errorf("a VPN door was judged %q", f.Level)
	}
}

func TestDevicesCannotSendUsElsewhere(t *testing.T) {
	touched := false
	victim := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { touched = true }))
	defer victim.Close()
	elsewhere := strings.Replace(victim.URL, "127.0.0.1", "localhost", 1)
	if a, _ := describe(elsewhere+"/desc.xml", loopback); a != nil {
		t.Error("followed an address on another host")
	}
	if _, doors := describe(router(t, elsewhere+"/control").URL+"/desc.xml", loopback); len(doors) != 0 {
		t.Error("sent a request to another host")
	}
	hop := httptest.NewServer(http.RedirectHandler(victim.URL, http.StatusFound))
	defer hop.Close()
	describe(hop.URL, loopback)
	if touched {
		t.Error("a device made us call another machine")
	}
}

func TestForgedName(t *testing.T) {
	impostor := httptest.NewTLSServer(http.NotFoundHandler())
	defer impostor.Close()
	r := &Result{Names: []NameCheck{{Server: loopback, Answered: true, Forged: []string{"www.paypal.com was sent to 10.0.0.66"}}, {Server: loopback}}}
	if f := judge(r, nil); len(f) != 1 || f[0].Level != "act" {
		t.Fatalf("got %+v", f)
	}
}

func TestGapsAreAdmitted(t *testing.T) {
	r := &Result{Names: []NameCheck{{Server: loopback}}}
	r.noteGaps(nil)
	if len(r.Unknown) != 2 {
		t.Errorf("silent router and name server: %q", r.Unknown)
	}
	r = &Result{Names: []NameCheck{{Server: loopback, Answered: true}}}
	r.noteGaps(map[netip.Addr]*Announcement{loopback: {Services: []string{"upnp:InternetGatewayDevice"}}})
	if len(r.Unknown) != 0 {
		t.Errorf("everything answered, but got %q", r.Unknown)
	}
}

func TestHistory(t *testing.T) {
	p := netip.MustParsePrefix("192.168.1.0/24")
	ip := func(s string) netip.Addr { return netip.MustParseAddr("192.168.1." + s) }
	path := filepath.Join(t.TempDir(), "homecheck")
	s := openStore(path)
	s.remember(&Result{Range: p, RouterID: "aa", Label: "Main router", Devices: []Device{{IP: ip("5"), MAC: "m1", Name: "Kitchen TV"}, {IP: ip("6"), MAC: "m2"}}})
	if err := s.save(); err != nil {
		t.Fatal(err)
	}

	s = openStore(path)
	next := &Result{Range: p, RouterID: "aa", Devices: []Device{{IP: ip("9"), MAC: "m1"}, {IP: ip("5"), MAC: "m3"}}}
	s.remember(next)
	if len(s.Networks) != 1 || next.Label != "Main router" {
		t.Fatalf("the same network was stored twice: %+v", s.Networks)
	}
	if next.Devices[0].New || next.Devices[0].Name != "Kitchen TV" {
		t.Error("a device that moved address was forgotten")
	}
	if !next.Devices[1].New {
		t.Error("a new device on an old address was missed")
	}

	far := &Result{Range: p, Distant: true, Devices: []Device{{IP: ip("9")}, {IP: ip("77")}}}
	s.remember(far)
	if len(s.Networks) != 1 || len(far.Devices) != 3 || far.Devices[0].Name != "Kitchen TV" || slices.ContainsFunc(far.Devices, func(d Device) bool { return d.New }) {
		t.Errorf("view through the mesh: %+v", far.Devices)
	}

	s.remember(&Result{Range: p, RouterID: "bb"})
	if len(s.Networks) != 2 {
		t.Error("another home with the same range replaced this one")
	}
}

func TestPhoneThatComesHomeIsNotNew(t *testing.T) {
	ip := func(s string) netip.Addr { return netip.MustParseAddr("10.0.0." + s) }
	tv, phone := Device{IP: ip("5"), MAC: "m1", Name: "TV"}, Device{IP: ip("6"), MAC: "m2", Name: "Phone"}
	home := &Result{Devices: []Device{tv, phone}}
	away := &Result{Devices: []Device{tv}}
	away.compare(home)
	back := &Result{Devices: []Device{tv, phone, {IP: ip("7"), MAC: "m9"}}}
	back.compare(away)
	if back.Devices[1].New || !back.Devices[2].New {
		t.Errorf("got %+v", back.Devices)
	}
}

func TestNewDeviceStaysNewForOneSitting(t *testing.T) {
	ip := func(s string) netip.Addr { return netip.MustParseAddr("10.0.0." + s) }
	start := time.Now()
	check := func(after time.Duration, old *Result, ips ...string) *Result {
		r := &Result{Scanned: start.Add(after)}
		for _, s := range ips {
			r.Devices = append(r.Devices, Device{IP: ip(s)})
		}
		if old != nil {
			r.compare(old)
		}
		return r
	}
	first := check(0, nil, "5")
	second := check(24*time.Hour, first, "5", "6")
	again := check(24*time.Hour+10*time.Second, second, "5", "6")
	later := check(48*time.Hour, again, "5", "6")
	if !second.Devices[1].New || !again.Devices[1].New || again.Devices[0].New || later.Devices[1].New {
		t.Errorf("second %v, again %v, later %v", second.Devices, again.Devices, later.Devices)
	}
}

func TestPlainNames(t *testing.T) {
	for name, want := range map[string]string{
		"cs_0024b1000011aaaa":                              "ChargePoint charger",
		"Nest-Wifi-point-0123456789abcdef0123456789abcdef": "Nest Wifi point",
		"Bose-Smart-Soundbar--0123456789abcdef0123456789":  "Bose Smart Soundbar",
		"ESP_3531BB":       "Smart plug, light or sensor",
		"KM7D0000":         "Kyocera printer",
		"Living Room TV":   "Living Room TV",
		"amazon-lookalike": "amazon-lookalike",
		"0123456789abcdef": "0123456789abcdef",
	} {
		if got := (Device{Name: name}).title(); got != want {
			t.Errorf("%s became %q", name, got)
		}
	}
}

func TestNameTheyChoseSticks(t *testing.T) {
	ip := netip.MustParseAddr("10.0.0.5")
	r := &Result{Devices: []Device{{IP: ip, MAC: "m1", Name: "cs_0024b1000011aaaa", Telnet: 23}}}
	r.Findings = judge(r, nil)
	if !r.rename(ip, "Garage charger\x00") || r.Devices[0].Title != "Garage charger" || !strings.HasPrefix(r.Findings[0].Title, "Garage charger still") {
		t.Fatalf("got %+v", r)
	}
	next := &Result{Devices: []Device{{IP: netip.MustParseAddr("10.0.0.9"), MAC: "m1"}}}
	next.compare(r)
	if next.Devices[0].Given != "Garage charger" {
		t.Error("the chosen name was lost when the device moved address")
	}
	if r.rename(netip.MustParseAddr("10.0.0.77"), "x") {
		t.Error("renamed a device that isn't there")
	}
}

func TestSameDoorsAreOneFinding(t *testing.T) {
	r := &Result{Devices: []Device{{IP: loopback, Self: true}}, Doors: []PortMapping{{Outside: 1, Inside: 1, Device: loopback}, {Outside: 2, Inside: 2, Device: loopback}, {Outside: 3, Inside: 22, Device: loopback}}}
	f := judge(r, nil)
	if len(f) != 2 || f[0].Level != "act" || len(f[1].Proof) != 2 {
		t.Errorf("got %+v", f)
	}
}

func TestDistantViewKeepsWhatWasLearnedUpClose(t *testing.T) {
	ip := func(s string) netip.Addr { return netip.MustParseAddr("10.0.0." + s) }
	near := &Result{Doors: []PortMapping{{Inside: 5555, Device: ip("5")}}, Devices: []Device{{IP: ip("5"), Name: "TV", ADB: &ADB{Port: 5555, Open: true}}}}
	far := &Result{Distant: true, Devices: []Device{{IP: ip("8")}}}
	far.compare(near)
	if len(far.Doors) != 1 || len(far.Devices) != 2 || far.Devices[1].ADB == nil || !far.Devices[1].Quiet {
		t.Errorf("got %+v", far)
	}
}

func TestAnotherHomeNeedsPermission(t *testing.T) {
	p := netip.MustParsePrefix("192.168.1.0/24")
	s := &Store{Networks: []*Result{{Range: p, RouterID: "aa"}}}
	if !s.knows(p, "aa") {
		t.Error("the same router was not recognised")
	}
	if s.knows(p, "bb") || s.knows(p, "") {
		t.Error("a scan could start on a network nobody vouched for")
	}
}

func TestNamesWithoutHardwareAddresses(t *testing.T) {
	ip := func(s string) netip.Addr { return netip.MustParseAddr("10.0.0." + s) }
	old := &Result{Devices: []Device{{IP: ip("5"), Name: "Kitchen TV"}, {IP: ip("6")}}}
	now := &Result{Devices: []Device{{IP: ip("9"), Name: "Kitchen TV"}, {IP: ip("6")}, {IP: ip("7"), Name: "X96Q"}}}
	now.compare(old)
	if now.Devices[0].New || now.Devices[1].New || !now.Devices[2].New {
		t.Errorf("got %+v", now.Devices)
	}
	now.addNamed(map[netip.Addr]string{ip("6"): "Printer", ip("8"): "Old phone"})
	if len(now.Devices) != 4 || now.Devices[1].Name != "Printer" || !now.Devices[3].Quiet {
		t.Errorf("got %+v", now.Devices)
	}
}

func TestPageIsClosedToOthers(t *testing.T) {
	app := &App{store: &Store{path: filepath.Join(t.TempDir(), "h.json")}, lastSeen: time.Now(), lastLook: time.Now().Add(time.Hour)}
	app.state = State{Phase: "ready", Range: "10.0.0.0/24"}
	host, key := "127.0.0.1:9", "secret"
	guard := app.handler(host, key)
	ask := func(method, path, host, key, body string) int {
		r := httptest.NewRequestWithContext(context.Background(), method, "http://"+host+path, strings.NewReader(body))
		if key != "" {
			r.Header.Set("X-Key", key)
		}
		w := httptest.NewRecorder()
		guard.ServeHTTP(w, r)
		return w.Code
	}
	for _, c := range []struct {
		what               string
		method, path, h, k string
		body               string
		want               int
	}{
		{"the page", "GET", "/", host, "", "", 200},
		{"state with the key", "GET", "/state", host, key, "", 200},
		{"state without the key", "GET", "/state", host, "", "", 403},
		{"a disguised address", "GET", "/", "evil.example", "", "", 403},
		{"a scan without the key", "POST", "/scan", host, "", `{"Mine":true}`, 403},
		{"a name without the key", "POST", "/name", host, "", `{"Range":"10.0.0.0/24","IP":"10.0.0.5","Name":"x"}`, 403},
		{"a name for nothing", "POST", "/name", host, key, `{"Range":"10.0.0.0/24","IP":"10.0.0.5","Name":"x"}`, 404},
		{"nonsense", "POST", "/scan", host, key, `{`, 400},
	} {
		if got := ask(c.method, c.path, c.h, c.k, c.body); got != c.want {
			t.Errorf("%s: got %d, want %d", c.what, got, c.want)
		}
	}
}
