package main

import (
	"regexp"
	"strings"
)

// Factory names are codes. These are the common ones, in words.
var factoryNames = []struct {
	pattern     *regexp.Regexp
	plain, kind string
}{
	{regexp.MustCompile(`^cs_0024b1`), "ChargePoint charger", "Car charger"},
	{regexp.MustCompile(`^myq-`), "myQ garage door", "Smart home device"},
	{regexp.MustCompile(`^(esp[_-]|rda59xx|tasmota|shelly)`), "Smart plug, light or sensor", "Smart home device"},
	{regexp.MustCompile(`^(hs|kp|ep|kl|es)\d{3}`), "Kasa plug, switch or light", "Smart home device"},
	{regexp.MustCompile(`^amazonplug`), "Amazon smart plug", "Smart home device"},
	{regexp.MustCompile(`^amazon-[0-9a-f]{9}$`), "Amazon device", ""},
	{regexp.MustCompile(`^blink-sync-module`), "Blink camera hub", "Camera"},
	{regexp.MustCompile(`^blink-device`), "Blink camera", "Camera"},
	{regexp.MustCompile(`^km[0-9a-f]{6}$`), "Kyocera printer", "Printer"},
	{regexp.MustCompile(`^nest-thermostat`), "Nest thermostat", "Smart home device"},
	{regexp.MustCompile(`^nest-wifi-point`), "Nest Wifi point", "Wi-Fi point"},
	{regexp.MustCompile(`^wdmycloud`), "WD My Cloud drive", "Computer"},
}

var serialEnding = regexp.MustCompile(`(?i)[-_ ]+[0-9a-f]{12,}$`)

func plainName(name string) (plain, kind string) {
	low := strings.ToLower(name)
	for _, f := range factoryNames {
		if f.pattern.MatchString(low) {
			return f.plain, f.kind
		}
	}
	if short := serialEnding.ReplaceAllString(name, ""); short != name && short != "" {
		return strings.NewReplacer("-", " ", "_", " ").Replace(short), ""
	}
	return name, ""
}

// title is what the person sees: their own name for it first.
func (d Device) title() string {
	plain, _ := plainName(d.Name)
	switch {
	case d.Given != "":
		return d.Given
	case d.Router:
		return "Router"
	case d.Self:
		return "This computer"
	case plain != "":
		return plain
	case d.Model != "":
		return d.Model
	}
	return "Unnamed device"
}
