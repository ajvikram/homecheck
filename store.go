package main

import (
	"encoding/csv"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Store keeps past results on this computer only.
type Store struct {
	path     string
	Networks []*Result
}

func openStore(dir string) *Store {
	s := &Store{path: filepath.Join(dir, "history.json")}
	if b, err := os.ReadFile(s.path); err == nil {
		json.Unmarshal(b, s)
	}
	for _, r := range s.Networks {
		r.setTitles()
		r.Findings = mergeSame(r.Findings)
	}
	return s
}

func (r *Result) setTitles() {
	for i := range r.Devices {
		r.Devices[i].Title = r.Devices[i].title()
	}
}

// rename also corrects the findings, which mention the device by name.
func (r *Result) rename(ip netip.Addr, name string) bool {
	for i := range r.Devices {
		d := &r.Devices[i]
		if d.IP != ip {
			continue
		}
		old := *d
		d.Given = clean(name)
		for j := range r.Findings {
			if f := &r.Findings[j]; f.Device == ip {
				f.Title = strings.Replace(f.Title, old.inSentence(), d.inSentence(), 1)
				f.Title = strings.Replace(f.Title, old.atStart(), d.atStart(), 1)
			}
		}
		r.setTitles()
		return true
	}
	return false
}

func dataDir() string {
	base, err := os.UserConfigDir()
	if err != nil {
		base = os.TempDir()
	}
	return filepath.Join(base, "homecheck")
}

// find matches a network by its range and its router. Two homes can use the
// same range, so a different router means a different network.
func (s *Store) find(p netip.Prefix, routerID string) *Result {
	for _, r := range s.Networks {
		if r.Range == p && (routerID == "" || r.RouterID == "" || r.RouterID == routerID) {
			return r
		}
	}
	return nil
}

func (s *Store) knows(p netip.Prefix, routerID string) bool {
	r := s.find(p, routerID)
	return r != nil && routerID != "" && r.RouterID == routerID
}

// remember compares a result with the last one from the same network, then
// replaces it.
func (s *Store) remember(r *Result) {
	old := s.find(r.Range, r.RouterID)
	if old != nil {
		r.compare(old)
		if r.RouterID == "" {
			r.RouterID = old.RouterID
		}
		if r.Label == "" {
			r.Label = old.Label
		}
	}
	for i, n := range s.Networks {
		if n == old && old != nil {
			s.Networks[i] = r
			return
		}
	}
	s.Networks = append(s.Networks, r)
}

// newFor keeps the mark while someone checks again in one sitting.
const newFor = time.Hour

// compare marks devices never met before and fills gaps from the last check.
func (r *Result) compare(old *Result) {
	met := old.Met
	if met == nil {
		met = old.meet(nil)
	}
	before := map[string]Device{}
	hardware := false
	for _, d := range old.Devices {
		for _, k := range d.keys() {
			before[k] = d
		}
		hardware = hardware || d.MAC != ""
	}
	seen := map[netip.Addr]bool{}
	for i := range r.Devices {
		d := &r.Devices[i]
		seen[d.IP] = true
		keys := d.keys()
		if d.MAC != "" && hardware {
			keys = keys[:1] // the hardware address is the best proof, so it decides alone
		}
		known := slices.ContainsFunc(keys, func(k string) bool { return met[k] })
		stillNew := false
		for _, k := range keys {
			if b, ok := before[k]; ok {
				if d.Name == "" {
					d.Name = b.Name
				}
				d.Given = b.Given
				if d.Kind == "" {
					d.Kind = b.Kind
				}
				stillNew = b.New && r.Scanned.Sub(old.Scanned) < newFor
				break
			}
		}
		d.New = (!known || stillNew) && !r.Distant && !old.Distant && !d.Self
	}
	if r.Distant && !old.Distant {
		// The view through another router shows less, so keep what was learned up close.
		r.Doors, r.Names, r.Unknown = old.Doors, old.Names, old.Unknown
		for _, d := range old.Devices {
			if !seen[d.IP] {
				d.Quiet, d.New = true, false
				r.Devices = append(r.Devices, d)
			}
		}
	}
	r.Met = r.meet(met)
}

func (r *Result) meet(met map[string]bool) map[string]bool {
	all := maps.Clone(met)
	if all == nil {
		all = map[string]bool{}
	}
	for _, d := range r.Devices {
		for _, k := range d.keys() {
			all[k] = true
		}
	}
	return all
}

// keys lists what can identify a device later, best first.
func (d Device) keys() []string {
	var out []string
	if d.MAC != "" {
		out = append(out, "hardware "+d.MAC)
	}
	if d.Name != "" {
		out = append(out, "name "+d.Name)
	}
	return append(out, "address "+d.IP.String())
}

func (s *Store) save() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.path, b, 0o600)
}

// knownBad counts how often each product name was seen on a hijacked box.
type knownBad map[string]int

const synthientList = "https://raw.githubusercontent.com/synthient/public-research/main/2026/01/kimwolf/"

// loadKnownBad fetches Synthient's lists. They carry no licence to copy, so
// they are read from the source, and only once an open device is found.
func loadKnownBad() knownBad {
	list := knownBad{}
	client := &http.Client{Timeout: 6 * time.Second}
	for _, file := range []string{"product_devices.csv", "product_models.csv"} {
		resp, err := client.Get(synthientList + file)
		if err != nil {
			continue
		}
		if resp.StatusCode == http.StatusOK {
			list.read(io.LimitReader(resp.Body, 1<<20))
		}
		resp.Body.Close()
	}
	return list
}

func (k knownBad) read(r io.Reader) {
	rows := csv.NewReader(r)
	rows.FieldsPerRecord = -1
	rows.LazyQuotes = true
	for {
		row, err := rows.Read()
		if err != nil {
			return
		}
		if len(row) < 2 || row[0] == "" || row[0] == "(empty)" {
			continue
		}
		if n, err := strconv.Atoi(row[1]); err == nil {
			k[strings.ToLower(row[0])] = max(n, k[strings.ToLower(row[0])])
		}
	}
}

// find ignores names seen only a few times, since those prove little.
func (k knownBad) find(a *ADB) (string, int) {
	const enough = 100
	for _, name := range []string{a.Device, a.Model} {
		if n := k[strings.ToLower(name)]; name != "" && n >= enough {
			return name, n
		}
	}
	return "", 0
}
