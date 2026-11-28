// Package dns is Postern's name server for the home network. Devices ask it
// for names ("netflix.com?"); it passes each question to an upstream server,
// records who asked for what, and can refuse names on the block list.
//
// It only reads the parts of a DNS message it needs (the question, the
// result code and the addresses in the answer); everything else is passed
// through untouched.
package dns

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

var errMalformed = errors.New("malformed dns message")

const (
	typeA     = 1
	typeCNAME = 5
	typeAAAA  = 28
	classIN   = 1
)

var typeNames = map[uint16]string{
	1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
	33: "SRV", 35: "NAPTR", 64: "SVCB", 65: "HTTPS", 255: "ANY",
}

func typeName(t uint16) string {
	if n, ok := typeNames[t]; ok {
		return n
	}
	return "TYPE" + strconv.Itoa(int(t))
}

var rcodeNames = []string{"ok", "format error", "server failure", "no such name", "not implemented", "refused"}

func rcodeName(c int) string {
	if c >= 0 && c < len(rcodeNames) {
		return rcodeNames[c]
	}
	return "error " + strconv.Itoa(c)
}

// question is the first question in a query.
type question struct {
	ID    uint16
	Name  string // lower case, no trailing dot
	Type  uint16
	Class uint16
	End   int // offset just past the question
	RD    bool
}

func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	end := -1 // where reading continues after a compression pointer
	for jumps := 0; ; {
		if off >= len(msg) {
			return "", 0, errMalformed
		}
		n := int(msg[off])
		switch {
		case n == 0:
			off++
			if end < 0 {
				end = off
			}
			return strings.ToLower(strings.Join(labels, ".")), end, nil
		case n&0xC0 == 0xC0:
			if off+1 >= len(msg) || jumps > 16 {
				return "", 0, errMalformed
			}
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(msg[off:]) & 0x3FFF)
			jumps++
		case n&0xC0 != 0:
			return "", 0, errMalformed
		default:
			if off+1+n > len(msg) {
				return "", 0, errMalformed
			}
			labels = append(labels, string(msg[off+1:off+1+n]))
			off += 1 + n
		}
	}
}

func parseQuestion(msg []byte) (question, error) {
	if len(msg) < 12 || binary.BigEndian.Uint16(msg[4:]) < 1 {
		return question{}, errMalformed
	}
	q := question{ID: binary.BigEndian.Uint16(msg), RD: msg[2]&0x01 != 0}
	if msg[2]&0x80 != 0 { // a response, not a query
		return question{}, errMalformed
	}
	name, off, err := readName(msg, 12)
	if err != nil || off+4 > len(msg) {
		return question{}, errMalformed
	}
	q.Name = name
	q.Type = binary.BigEndian.Uint16(msg[off:])
	q.Class = binary.BigEndian.Uint16(msg[off+2:])
	q.End = off + 4
	return q, nil
}

// answerInfo is what Postern shows about an answer: its result and addresses.
type answerInfo struct {
	Rcode int
	Addrs []string // A/AAAA addresses, then CNAME targets as "→ name"
}

func parseAnswer(msg []byte) (answerInfo, error) {
	if len(msg) < 12 {
		return answerInfo{}, errMalformed
	}
	a := answerInfo{Rcode: int(msg[3] & 0x0F)}
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	an := int(binary.BigEndian.Uint16(msg[6:]))
	off := 12
	for i := 0; i < qd; i++ {
		_, o, err := readName(msg, off)
		if err != nil {
			return a, err
		}
		off = o + 4
	}
	for i := 0; i < an && len(a.Addrs) < 8; i++ {
		_, o, err := readName(msg, off)
		if err != nil || o+10 > len(msg) {
			return a, errMalformed
		}
		typ := binary.BigEndian.Uint16(msg[o:])
		rdlen := int(binary.BigEndian.Uint16(msg[o+8:]))
		rd := o + 10
		if rd+rdlen > len(msg) {
			return a, errMalformed
		}
		switch {
		case typ == typeA && rdlen == 4:
			a.Addrs = append(a.Addrs, netip.AddrFrom4([4]byte(msg[rd:rd+4])).String())
		case typ == typeAAAA && rdlen == 16:
			a.Addrs = append(a.Addrs, netip.AddrFrom16([16]byte(msg[rd:rd+16])).String())
		case typ == typeCNAME:
			if n, _, err := readName(msg, rd); err == nil {
				a.Addrs = append(a.Addrs, "→ "+n)
			}
		}
		off = rd + rdlen
	}
	return a, nil
}

// blockedReply answers a blocked query: 0.0.0.0 / :: for addresses (so apps
// fail fast instead of retrying), an empty answer for anything else.
func blockedReply(query []byte, q question) []byte {
	out := make([]byte, 0, q.End+32)
	out = append(out, query[:q.End]...)
	out[2] = 0x80 | (query[2] & 0x79) // response, keep opcode + RD
	out[3] = 0x80                     // recursion available, NOERROR
	binary.BigEndian.PutUint16(out[4:], 1)
	binary.BigEndian.PutUint16(out[8:], 0)
	binary.BigEndian.PutUint16(out[10:], 0)
	var rdata []byte
	switch q.Type {
	case typeA:
		rdata = make([]byte, 4)
	case typeAAAA:
		rdata = make([]byte, 16)
	}
	if rdata == nil || q.Class != classIN {
		binary.BigEndian.PutUint16(out[6:], 0)
		return out
	}
	binary.BigEndian.PutUint16(out[6:], 1)
	out = append(out, 0xC0, 12) // name: pointer to the question
	out = binary.BigEndian.AppendUint16(out, q.Type)
	out = binary.BigEndian.AppendUint16(out, classIN)
	out = binary.BigEndian.AppendUint32(out, 60) // TTL
	out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
	return append(out, rdata...)
}

// errorReply answers with only a result code (e.g. server failure, refused).
func errorReply(query []byte, q question, rcode byte) []byte {
	out := append([]byte(nil), query[:q.End]...)
	out[2] = 0x80 | (query[2] & 0x79)
	out[3] = 0x80 | rcode
	binary.BigEndian.PutUint16(out[4:], 1)
	for i := 6; i < 12; i++ {
		out[i] = 0
	}
	return out
}
