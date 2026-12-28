// Homecheck looks for hijacked devices on a home network.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

//go:embed web/index.html
var page []byte

const idleLimit = 3 * time.Minute

type App struct {
	mu       sync.Mutex
	store    *Store
	state    State
	lastSeen time.Time
	lastLook time.Time
}

// State is everything the page shows.
type State struct {
	Phase    string // "ready", "scanning", "done" or "failed"
	Step     string
	Percent  int
	Error    string
	Range    string // the network this computer is on now
	Known    bool   // checked before, so it doesn't need permission again
	Upstream string // a second home router found in front of this one
	Networks []*Result
}

func main() {
	text := flag.Bool("text", false, "print results here instead of opening a page")
	noBrowser := flag.Bool("no-browser", false, "print the page address instead of opening it")
	flag.Parse()

	app := &App{store: openStore(dataDir()), lastSeen: time.Now()}
	app.look()
	if *text {
		os.Exit(app.runText())
	}
	if err := app.serve(*noBrowser); err != nil {
		fmt.Fprintln(os.Stderr, "homecheck:", err)
		os.Exit(1)
	}
}

// look finds out which network this is without touching any device on it. It
// runs again while the page is open, so joining another Wi-Fi shows up there.
func (a *App) look() {
	n, err := currentNetwork()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lastLook = time.Now()
	if a.state.Phase == "scanning" {
		return
	}
	a.state.Networks = a.store.Networks
	if err != nil {
		a.state.Phase, a.state.Error = "failed", err.Error()
		return
	}
	if a.state.Phase == "done" && a.state.Range == n.Prefix.String() {
		return
	}
	a.state.Phase, a.state.Range, a.state.Error, a.state.Upstream = "ready", n.Prefix.String(), "", ""
	// Other homes use the same range, so only the router itself proves which one this is.
	router := arpTable()[n.Gateway]
	a.state.Known = a.store.knows(n.Prefix, router)
}

func (a *App) report(step string, percent int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.state.Step, a.state.Percent = step, percent
}

func (a *App) scan(ctx context.Context, upstream bool) {
	n, err := currentNetwork()
	if err != nil {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.state.Phase, a.state.Error = "failed", err.Error()
		return
	}
	results := []*Result{scanHere(ctx, n, a.report)}
	if results[0].Range.String() == "192.168.86.0/24" {
		results[0].Label = "Google mesh"
	}
	hop := secondHop()
	above, found := upstreamHome(hop, n.Prefix)
	if found && upstream {
		r := scanUpstream(ctx, above, hop, a.report)
		r.Label = "Main router"
		r.Unknown = []string{"Seen from the other side of a router. Join this Wi-Fi and check again for the full result."}
		results = append(results, r)
	}
	a.report("Weighing what was found", 97)
	var list knownBad
	for _, r := range results {
		for _, d := range r.Devices {
			if d.ADB != nil && d.ADB.Open && list == nil {
				list = loadKnownBad()
			}
		}
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	for _, r := range results {
		a.store.remember(r)
		r.Findings = judge(r, list)
		r.setTitles()
	}
	a.state = State{Phase: "done", Range: n.Prefix.String(), Known: true, Networks: a.store.Networks}
	if found && !upstream {
		a.state.Upstream = hop.String()
	}
	if err := a.store.save(); err != nil {
		a.state.Error = "The results could not be saved: " + err.Error()
	}
}

func (a *App) serve(noBrowser bool) error {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	host := listener.Addr().String()
	key := rand.Text()

	address := "http://" + host + "/#" + key
	fmt.Println("Homecheck is open at", address)
	fmt.Println("It stops by itself a few minutes after you close the page.")
	if !noBrowser {
		openBrowser(address)
	}
	server := &http.Server{Handler: a.handler(host, key), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		for range time.Tick(10 * time.Second) {
			a.mu.Lock()
			quit := a.state.Phase != "scanning" && time.Since(a.lastSeen) > idleLimit
			a.mu.Unlock()
			if quit {
				server.Close()
			}
		}
	}()
	if err := server.Serve(listener); err != http.ErrServerClosed {
		return err
	}
	return nil
}

func (a *App) handler(host, key string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Write(page)
	})
	mux.HandleFunc("GET /state", a.sendState)
	mux.HandleFunc("POST /scan", a.startScan)
	mux.HandleFunc("POST /name", a.nameDevice)

	// Other web pages must not be able to read results or start a scan, so
	// every call needs the key and the exact local address.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != host || (r.URL.Path != "/" && r.Header.Get("X-Key") != key) {
			http.Error(w, "not allowed", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (a *App) sendState(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	stale := time.Since(a.lastLook) > 4*time.Second
	a.mu.Unlock()
	if stale {
		a.look()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lastSeen = time.Now()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(a.state)
}

func (a *App) startScan(w http.ResponseWriter, r *http.Request) {
	var ask struct{ Mine, Upstream bool }
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&ask); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	a.look()
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case a.state.Phase == "scanning":
	case a.state.Phase == "failed":
	case !a.state.Known && !ask.Mine:
		http.Error(w, "confirm this is your network first", http.StatusForbidden)
		return
	default:
		a.state.Phase, a.state.Step, a.state.Percent, a.state.Error = "scanning", "Starting", 2, ""
		go a.scan(context.Background(), ask.Upstream)
	}
	w.WriteHeader(http.StatusAccepted)
}

func (a *App) nameDevice(w http.ResponseWriter, r *http.Request) {
	var ask struct {
		Range netip.Prefix
		IP    netip.Addr
		Name  string
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&ask); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, n := range a.store.Networks {
		if n.Range == ask.Range && n.rename(ask.IP, ask.Name) {
			if err := a.store.save(); err != nil {
				http.Error(w, "could not save", http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	http.Error(w, "no such device", http.StatusNotFound)
}

func openBrowser(address string) {
	switch runtime.GOOS {
	case "darwin":
		exec.Command("open", address).Start()
	case "windows":
		exec.Command("rundll32", "url.dll,FileProtocolHandler", address).Start()
	default:
		exec.Command("xdg-open", address).Start()
	}
}

func (a *App) runText() int {
	if a.state.Phase == "failed" {
		fmt.Fprintln(os.Stderr, "homecheck:", a.state.Error)
		return 1
	}
	input := bufio.NewScanner(os.Stdin)
	yes := func(question string) bool {
		fmt.Print(question, " [y/N] ")
		return input.Scan() && strings.EqualFold(strings.TrimSpace(input.Text()), "y")
	}
	if !a.state.Known && !yes("Is "+a.state.Range+" your own network?") {
		return 1
	}
	a.scan(context.Background(), false)
	if a.state.Upstream != "" && yes("Is "+a.state.Upstream+" your main router? Check the devices on it too?") {
		a.scan(context.Background(), true)
	}
	if a.state.Phase == "failed" {
		fmt.Fprintln(os.Stderr, "homecheck:", a.state.Error)
		return 1
	}
	urgent := 0
	for _, r := range a.state.Networks {
		fmt.Printf("\n%s  %s\n", networkName(r), r.Scanned.Format("2 Jan 15:04"))
		for _, d := range r.Devices {
			kind := d.Kind
			if d.Quiet {
				kind = strings.TrimSpace(kind + " (quiet)")
			}
			fmt.Printf("  %-15s  %-28.28s  %s\n", d.IP, d.Title, kind)
		}
		for _, gap := range r.Unknown {
			fmt.Println("  [not checked]", gap)
		}
		for _, f := range r.Findings {
			if f.Level == "act" {
				urgent++
			}
			fmt.Printf("  [%s] %s\n        %s\n", f.Level, f.Title, strings.Join(f.Proof, "\n        "))
		}
	}
	if urgent > 0 {
		return 2
	}
	return 0
}

func networkName(r *Result) string {
	if r.Label != "" {
		return r.Label + " (" + shortRange(r.Range) + ")"
	}
	return shortRange(r.Range)
}

func shortRange(p netip.Prefix) string {
	if p.Bits() < 24 {
		return p.String()
	}
	b := p.Addr().As4()
	return fmt.Sprintf("%d.%d.%d.x", b[0], b[1], b[2])
}
