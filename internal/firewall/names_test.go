package firewall

import (
	"encoding/binary"
	"testing"

	"postern/internal/store"
)

func TestGenericNames(t *testing.T) {
	for _, n := range []string{"Android.local", "Android-5", "Android_FPJYCHXB", "Samsung-2", "c4299665c4a6", "ESP_3A2F1B", "iPad", "linux-Standard-PC-i440FX-PIIX-1996", ""} {
		if !Generic(n) {
			t.Errorf("%q should be generic", n)
		}
	}
	for _, n := range []string{"steve's 9th Fire TV", "Ray TV", "Google TV Streamer", "HomeLabNas", "DESKTOP-NGKI3A5", "Logues-iPhone", "Galaxy S23 Ultra", "PS5-AB5110"} {
		if Generic(n) {
			t.Errorf("%q shouldn't be generic", n)
		}
	}
}

func TestParseDHCP(t *testing.T) {
	b := make([]byte, 240)
	b[0], b[1], b[2] = 1, 1, 6
	copy(b[28:], []byte{0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33})
	binary.BigEndian.PutUint32(b[236:], 0x63825363)
	b = append(b, 53, 1, 3) // DHCPREQUEST
	b = append(b, 12, 11)
	b = append(b, "Logues-iPad"...)
	b = append(b, 60, 15)
	b = append(b, "android-dhcp-14"...)
	b = append(b, 255)
	mac, name, vendor, ok := parseDHCP(b)
	if !ok || mac != "aa:bb:cc:11:22:33" || name != "Logues-iPad" || vendor != "android-dhcp-14" {
		t.Fatalf("got %q %q %q %v", mac, name, vendor, ok)
	}
	b[0] = 2 // a reply from the router: ignored
	if _, _, _, ok := parseDHCP(b); ok {
		t.Fatal("parsed a DHCP reply")
	}
}

func TestFriendlyNames(t *testing.T) {
	f := friendly("Google-TV-Streamer-7139._googlecast._tcp.local", "_googlecast._tcp.local", map[string]string{"fn": "Living Room", "md": "Google TV Streamer"})
	if f.Name != "Living Room" || f.Model != "Google TV Streamer" {
		t.Fatalf("googlecast: %+v", f)
	}
	if f := friendly("AABBCCDDEEFF@Kitchen._raop._tcp.local", "_raop._tcp.local", nil); f.Name != "Kitchen" {
		t.Fatalf("raop: %+v", f)
	}
	if f := friendly("x._amzn-wplay._tcp.local", "_amzn-wplay._tcp.local", map[string]string{"n": "Bedroom Fire TV"}); f.Name != "Bedroom Fire TV" {
		t.Fatalf("fire tv: %+v", f)
	}
	if f := friendly("nas [aa:bb:cc:dd:ee:ff]._workstation._tcp.local", "_workstation._tcp.local", nil); f.Name != "nas" {
		t.Fatalf("workstation: %+v", f)
	}
}

func TestDeviceLabel(t *testing.T) {
	for _, c := range []struct {
		d    store.Device
		want string
	}{
		{store.Device{Name: "Mine", DHCPName: "x"}, "Mine"},
		{store.Device{DHCPName: "Galaxy-S23", Announced: "Ray TV", Hostname: "Android.local"}, "Galaxy-S23"},
		{store.Device{DHCPName: "android-5f2a1b", Announced: "Ray TV", Hostname: "Android.local"}, "Ray TV"},
		{store.Device{Hostname: "HomeLabNas.local"}, "HomeLabNas"},
		{store.Device{Hostname: "Android-5.local", Vendor: "Amazon", Model: "Fire TV"}, "Amazon Fire TV"},
		{store.Device{Hostname: "Android-5.local", Vendor: "Amazon"}, "Android-5"},
		{store.Device{Vendor: "Ring"}, "Ring device"},
		{store.Device{Vendor: "Private address", IP: "192.168.0.5"}, "Phone or laptop (192.168.0.5)"},
	} {
		if got := c.d.Label(); got != c.want {
			t.Errorf("%+v: %q, want %q", c.d, got, c.want)
		}
	}
}
