package portal

import (
	"strings"

	"postern/internal/store"
)

// deviceKind guesses what sort of device something is, from its names,
// model and maker, so the map can group devices and give each an icon.
func deviceKind(d store.Device, isRouter, isSelf bool) string {
	if isRouter {
		return "router"
	}
	if isSelf {
		return "server"
	}
	names := strings.ToLower(strings.Join([]string{d.Name, d.DHCPName, d.Announced, d.NetBIOS, d.Hostname, d.Model}, " "))
	vendor := strings.ToLower(d.Vendor)
	has := func(s string, words ...string) bool {
		for _, w := range words {
			if strings.Contains(s, w) {
				return true
			}
		}
		return false
	}
	switch {
	case has(names, "fire tv", "firetv", " tv", "tv ", "webos", "chromecast", "google tv", "streamer", "roku", "apple tv", "appletv", "shield", "bravia", "vizio", "hisense"),
		strings.HasSuffix(names, "tv"), has(vendor, "roku", "tpv display", "vizio", "hisense", "tcl"):
		return "tv"
	case has(names, "ps4", "ps5", "playstation", "xbox", "switch", "steamdeck", "steam deck"), has(vendor, "nintendo", "sony interactive", "valve"):
		return "console"
	case has(names, "ring", "arlo", "vmb", "camera", "cam-", "doorbell", "wyze", "eufy", "reolink", "blink"), has(vendor, "ring", "arlo", "wyze", "eufy", "reolink", "hikvision", "dahua", "amcrest", "blink"):
		return "camera"
	case has(names, "printer", "laserjet", "officejet", "deskjet", "epson", "brother", "canon"):
		return "printer"
	case has(names, "nas", "proxmox", "unraid", "truenas", "synology", "server", "homelab", "pve"):
		return "server"
	case has(names, "desktop-", "laptop-", "macbook", "imac", "thinkpad", "surface"): // a Windows VM is a computer, wherever it runs
		return "computer"
	case has(vendor, "proxmox", "synology", "qnap", "raspberry", "supermicro"):
		return "server"
	case has(vendor, "amazon") && has(names, "android", "amazon-", "aft"): // Fire TV sticks call themselves Android
		return "tv"
	case has(names, "iphone", "ipad", "pixel", "galaxy", "oneplus", "phone", "-s2", "android"), vendor == "private address":
		return "phone"
	case has(names, "desktop-", "laptop-", "macbook", "imac", "mac mini", "mac-mini", "thinkpad", "surface", "pc-", "-pc", "workstation"),
		d.NetBIOS != "", has(vendor, "dell", "hewlett", "lenovo", "asustek", "micro-star", "msi", "gigabyte", "intel", "quanta", "azurewave", "liteon", "cloud network", "realtek", "framework"):
		return "computer"
	case has(names, "sonos", "echo", "homepod", "nest audio", "nest mini", "speaker", "spotify"), has(vendor, "sonos", "bose"):
		return "speaker"
	case has(names, "hue", "bridge", "plug", "bulb", "light", "thermostat", "ecobee", "nest", "tuya", "shelly", "wled", "esp", "matter"),
		has(vendor, "espressif", "signify", "philips lighting", "tuya", "shelly", "texas instruments", "ecobee", "lifx", "wiz", "belkin", "tp-link", "silicon labs", "amazon", "google"):
		return "smart"
	case has(vendor, "ubiquiti", "netgear", "eero", "mikrotik", "cisco", "aruba", "zyxel"):
		return "network"
	case has(vendor, "apple"):
		return "phone"
	case has(vendor, "samsung", "lg", "microsoft"):
		return "other"
	}
	return "other"
}

// kindGroups is the order and wording of groups on the map.
var kindGroups = []struct{ ID, Label, Icon string }{
	{"router", "Router", "📡"},
	{"network", "Network gear", "📶"},
	{"server", "Servers", "🗄️"},
	{"computer", "Computers", "💻"},
	{"phone", "Phones and tablets", "📱"},
	{"tv", "TVs and streaming", "📺"},
	{"console", "Game consoles", "🎮"},
	{"speaker", "Speakers", "🔊"},
	{"camera", "Cameras and doorbells", "📷"},
	{"smart", "Smart home", "💡"},
	{"printer", "Printers", "🖨️"},
	{"other", "Other devices", "❔"},
}
