package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Finding is one thing worth telling the person, with what was actually seen.
type Finding struct {
	Level    string // "act", "fix" or "look"
	Title    string
	Device   netip.Addr
	Proof    []string
	Meaning  string
	Todo     []string
	Innocent string `json:",omitempty"`
}

var levels = []string{"act", "fix", "look"}

// inSentence is the title as it reads in the middle of a sentence.
func (d Device) inSentence() string {
	switch t := d.title(); {
	case t == "Unnamed device":
		return "the device at " + d.IP.String()
	case d.Given != "":
		return t
	case d.Router:
		return "your router"
	case d.Self:
		return "this computer"
	default:
		return t
	}
}

func (d Device) atStart() string {
	s := d.inSentence()
	return strings.ToUpper(s[:1]) + s[1:]
}

func judge(r *Result, list knownBad) []Finding {
	var out []Finding
	byIP := map[netip.Addr]Device{}
	for _, d := range r.Devices {
		byIP[d.IP] = d
		if d.ADB != nil {
			out = append(out, judgeADB(d, list))
		}
		if strings.Contains(strings.ToLower(d.Camera), "hipcam") {
			out = append(out, Finding{
				Level: "fix", Device: d.IP,
				Title:   d.atStart() + " is a camera with known security holes",
				Proof:   []string{fmt.Sprintf("Its video service calls itself %q.", d.Camera), "Flaws are published for cameras with that software: CVE-2022-38970, CVE-2023-50685 and CVE-2024-5096."},
				Meaning: "This software is inside many no-name cameras, and updates for it are rare. This is a weak spot, not proof of a break-in.",
				Todo: []string{
					"If you don't use it, unplug it.",
					"If you do, set a strong password and turn off P2P or remote viewing. One of the flaws lets strangers connect that way.",
					"Better: move it to your guest Wi-Fi, or replace it with a brand that sends updates.",
				},
				Innocent: "The flaws were found in certain models, and yours may differ. The name alone can't tell.",
			})
		}
		if d.Telnet != 0 {
			out = append(out, Finding{
				Level: "fix", Device: d.IP,
				Title:   d.atStart() + " still uses Telnet",
				Proof:   []string{fmt.Sprintf("Port %d answered with a Telnet login.", d.Telnet)},
				Meaning: "Telnet sends passwords in plain text, and home botnets look for it. This is a weak spot, not proof of a break-in.",
				Todo:    []string{"Turn Telnet off in the device's settings.", "If there is no such setting, update it or replace it."},
			})
		}
	}
	for _, n := range r.Names {
		if len(n.Forged) > 0 {
			out = append(out, Finding{
				Level: "act", Device: r.Gateway,
				Title:   "Your network is sending you to fake websites",
				Proof:   n.Forged,
				Meaning: fmt.Sprintf("The address book your network uses (%s) gave answers that failed the website's identity check.", n.Server),
				Todo: []string{
					"Don't sign in to anything on this Wi-Fi until this is fixed.",
					"Open your router's settings and set DNS back to automatic.",
					"Update the router and change its admin password.",
				},
				Innocent: "A sign-in page on hotel or guest Wi-Fi, or a work security filter, looks the same.",
			})
		}
	}
	for _, door := range r.Doors {
		out = append(out, judgeDoor(door, byIP[door.Device]))
	}
	if fresh := newcomers(r.Devices); len(fresh) > 0 {
		out = append(out, Finding{
			Level:    "look",
			Title:    plural(len(fresh), "device is", "devices are") + " new since your last check",
			Proof:    fresh,
			Meaning:  "New is not bad. Make sure you know what each one is.",
			Todo:     []string{"If you don't recognise one, change your Wi-Fi password."},
			Innocent: "Phones and laptops change their address on purpose, so a familiar one can look new.",
		})
	}
	out = mergeSame(out)
	slices.SortStableFunc(out, func(a, b Finding) int {
		return slices.Index(levels, a.Level) - slices.Index(levels, b.Level)
	})
	return out
}

// mergeSame joins findings that say the same thing about the same device.
func mergeSame(all []Finding) []Finding {
	var out []Finding
	for _, f := range all {
		i := slices.IndexFunc(out, func(o Finding) bool { return o.Title == f.Title && o.Device == f.Device && o.Meaning == f.Meaning })
		if i < 0 {
			out = append(out, f)
			continue
		}
		out[i].Proof = append(out[i].Proof, f.Proof...)
	}
	return out
}

func judgeADB(d Device, list knownBad) Finding {
	if !d.ADB.Open {
		return Finding{
			Level: "look", Device: d.IP,
			Title:    d.atStart() + " has Android debugging switched on",
			Proof:    []string{fmt.Sprintf("Port %d speaks Android debugging, but asked for approval before letting us in.", d.ADB.Port)},
			Meaning:  "Someone would have to approve a connection on the screen, so this is not an open door.",
			Todo:     []string{"If you don't use it, turn it off in Settings, Developer options.", "Never approve a debugging request you didn't start."},
			Innocent: "App developers and Home Assistant users often turn this on.",
		}
	}
	f := Finding{
		Level: "act", Device: d.IP,
		Title:   "Anyone on your network can take over " + d.inSentence(),
		Proof:   []string{fmt.Sprintf("Port %d let us in with no password and no approval.", d.ADB.Port)},
		Meaning: "This is the hole the Kimwolf botnet uses to hijack TV boxes. The open door is proven. Whether someone already used it is not.",
		Todo: []string{
			"Disconnect it from your Wi-Fi now.",
			"If it's a no-name TV box, projector or picture frame, stop using it. A factory reset may not remove what came built in.",
			"If it's a brand you trust, turn off debugging in Settings, Developer options, then check again.",
		},
	}
	if about := describeADB(d.ADB); about != "" {
		f.Proof = append(f.Proof, "It calls itself "+about+".")
	}
	if name, count := list.find(d.ADB); count > 0 {
		f.Proof = append(f.Proof, fmt.Sprintf("The name %q was seen %s times among boxes hijacked by Kimwolf (Synthient, January 2026).", name, thousands(count)))
		f.Meaning = "It has the hole the Kimwolf botnet uses, and its name matches boxes that botnet hijacked. Treat it as infected."
	}
	return f
}

func describeADB(a *ADB) string {
	var parts []string
	for _, s := range []string{a.Model, a.Product, a.Device} {
		if s != "" && !slices.Contains(parts, s) {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, " / ")
}

// Ports that should never be reachable from the internet on a home device.
var riskyPorts = map[int]string{
	22: "remote login", 23: "Telnet", 445: "file sharing", 3389: "Windows remote desktop",
	5555: "Android debugging", 5900: "screen sharing", 554: "camera video",
}

func judgeDoor(m PortMapping, d Device) Finding {
	d.IP = m.Device
	f := Finding{
		Level: "look", Device: m.Device,
		Title:    "The internet can reach " + d.inSentence(),
		Proof:    []string{fmt.Sprintf("Your router forwards %s port %d to port %d on %s.", m.Protocol, m.Outside, m.Inside, m.Device)},
		Meaning:  "A device or app asked the router to open this door.",
		Todo:     []string{"If you don't know why it's there, remove it in your router's port forwarding or UPnP settings."},
		Innocent: "Game consoles, Plex and VPN apps such as Tailscale open doors like this.",
	}
	if m.Reason != "" {
		f.Proof = append(f.Proof, fmt.Sprintf("The reason given was %q.", m.Reason))
	}
	if what, risky := riskyPorts[m.Inside]; risky {
		f.Level = "act"
		f.Meaning = "This opens " + what + " to the whole internet, which attackers scan for all day."
		f.Todo = []string{"Remove it in your router's port forwarding or UPnP settings now."}
		f.Innocent = "You may have set this up yourself. A VPN is a safer way in."
	}
	return f
}

func newcomers(devices []Device) []string {
	var out []string
	for _, d := range devices {
		if d.New {
			line := d.atStart()
			if !strings.Contains(line, d.IP.String()) {
				line += " (" + d.IP.String() + ")"
			}
			out = append(out, line)
		}
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func thousands(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
