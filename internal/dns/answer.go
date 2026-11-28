package dns

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

const (
	typePTR = 12
	typeSOA = 6
	typeOPT = 41
)

// walkRRs calls fn with the offset of each resource record's TTL (and its
// type) in the answer, authority and additional sections.
func walkRRs(msg []byte, fn func(ttlOff int, typ uint16)) bool {
	if len(msg) < 12 {
		return false
	}
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	n := int(binary.BigEndian.Uint16(msg[6:])) + int(binary.BigEndian.Uint16(msg[8:])) + int(binary.BigEndian.Uint16(msg[10:]))
	off := 12
	for i := 0; i < qd; i++ {
		_, o, err := readName(msg, off)
		if err != nil || o+4 > len(msg) {
			return false
		}
		off = o + 4
	}
	for i := 0; i < n; i++ {
		_, o, err := readName(msg, off)
		if err != nil || o+10 > len(msg) {
			return false
		}
		typ := binary.BigEndian.Uint16(msg[o:])
		rdlen := int(binary.BigEndian.Uint16(msg[o+8:]))
		if o+10+rdlen > len(msg) {
			return false
		}
		fn(o+4, typ)
		off = o + 10 + rdlen
	}
	return true
}

// cacheTTL is how long an answer may be reused: the smallest TTL in it.
// Negative answers (no such name / no data) use the SOA's TTL.
func cacheTTL(msg []byte) (uint32, bool) {
	var min uint32 = 1 << 31
	found := false
	ok := walkRRs(msg, func(o int, typ uint16) {
		if typ == typeOPT {
			return
		}
		if t := binary.BigEndian.Uint32(msg[o:]); t < min {
			min = t
		}
		found = true
	})
	if !ok {
		return 0, false
	}
	if !found {
		return 30, true // empty answer with no SOA: keep it briefly
	}
	return min, true
}

// ageTTLs lowers every TTL by age seconds (answers from the cache).
func ageTTLs(msg []byte, age uint32) {
	walkRRs(msg, func(o int, typ uint16) {
		if typ == typeOPT {
			return
		}
		t := binary.BigEndian.Uint32(msg[o:])
		if t > age {
			t -= age
		} else {
			t = 0
		}
		binary.BigEndian.PutUint32(msg[o:], t)
	})
}

// addrReply answers a question with the given addresses (local names).
// An empty list means "this name exists, but has no address of that type".
func addrReply(query []byte, q question, addrs []netip.Addr, ttl uint32) []byte {
	out := append([]byte(nil), query[:q.End]...)
	out[2] = 0x84 | (query[2] & 0x79) // response, authoritative, keep opcode + RD
	out[3] = 0x80
	binary.BigEndian.PutUint16(out[4:], 1)
	binary.BigEndian.PutUint16(out[8:], 0)
	binary.BigEndian.PutUint16(out[10:], 0)
	n := 0
	for _, a := range addrs {
		var rd []byte
		switch {
		case q.Type == typeA && a.Is4():
			b := a.As4()
			rd = b[:]
		case q.Type == typeAAAA && a.Is6() && !a.Is4In6():
			b := a.As16()
			rd = b[:]
		default:
			continue
		}
		out = append(out, 0xC0, 12)
		out = binary.BigEndian.AppendUint16(out, q.Type)
		out = binary.BigEndian.AppendUint16(out, classIN)
		out = binary.BigEndian.AppendUint32(out, ttl)
		out = binary.BigEndian.AppendUint16(out, uint16(len(rd)))
		out = append(out, rd...)
		n++
	}
	binary.BigEndian.PutUint16(out[6:], uint16(n))
	return out
}

// ptrReply answers a reverse lookup ("who is 192.168.1.20?") with a name.
func ptrReply(query []byte, q question, name string, ttl uint32) []byte {
	out := append([]byte(nil), query[:q.End]...)
	out[2] = 0x84 | (query[2] & 0x79)
	out[3] = 0x80
	binary.BigEndian.PutUint16(out[4:], 1)
	binary.BigEndian.PutUint16(out[6:], 1)
	binary.BigEndian.PutUint16(out[8:], 0)
	binary.BigEndian.PutUint16(out[10:], 0)
	var rd []byte
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if label == "" || len(label) > 63 {
			continue
		}
		rd = append(rd, byte(len(label)))
		rd = append(rd, label...)
	}
	rd = append(rd, 0)
	out = append(out, 0xC0, 12)
	out = binary.BigEndian.AppendUint16(out, typePTR)
	out = binary.BigEndian.AppendUint16(out, classIN)
	out = binary.BigEndian.AppendUint32(out, ttl)
	out = binary.BigEndian.AppendUint16(out, uint16(len(rd)))
	return append(out, rd...)
}

// reverseAddr turns "20.1.168.192.in-addr.arpa" into 192.168.1.20.
func reverseAddr(name string) (netip.Addr, bool) {
	rest, ok := strings.CutSuffix(name, ".in-addr.arpa")
	if !ok {
		return netip.Addr{}, false
	}
	p := strings.Split(rest, ".")
	if len(p) != 4 {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(p[3] + "." + p[2] + "." + p[1] + "." + p[0])
	return a, err == nil
}
