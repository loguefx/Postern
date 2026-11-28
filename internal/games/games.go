// Package games asks game servers whether they're up and who is playing.
//
// Minecraft (Java) uses the server list ping; Steam/Source games answer
// A2S_INFO over UDP; anything else is a plain "does the port answer" check.
package games

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

type Status struct {
	Up      bool
	Players int
	Max     int
	Names   []string // a sample of player names, when the server shares them
	Version string
	MOTD    string
	Map     string
	Ping    time.Duration
	Err     string
	Checked time.Time
}

// Query checks one server. kind is minecraft, source, tcp or udp.
func Query(ctx context.Context, kind, addr string) Status {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	start := time.Now()
	var st Status
	var err error
	switch kind {
	case "minecraft":
		st, err = minecraft(ctx, withPort(addr, "25565"))
	case "source":
		st, err = source(ctx, withPort(addr, "27015"))
	default:
		var c net.Conn
		c, err = (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		if err == nil {
			c.Close()
			st.Up = true
		}
	}
	st.Checked = time.Now()
	if err != nil {
		st.Up = false
		st.Err = explain(err)
		return st
	}
	if st.Ping == 0 {
		st.Ping = time.Since(start)
	}
	return st
}

func withPort(addr, port string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(addr, port)
}

func explain(err error) string {
	msg := err.Error()
	switch {
	case errors.Is(err, context.DeadlineExceeded), strings.Contains(msg, "timeout"):
		return "No answer (timed out)"
	case strings.Contains(msg, "refused"):
		return "Nothing is listening on that port"
	case strings.Contains(msg, "no such host"):
		return "That name doesn't exist"
	}
	return msg
}

// ---- Minecraft server list ping ----

func writeVarInt(b *bytes.Buffer, v int) {
	u := uint32(v)
	for {
		if u&^0x7f == 0 {
			b.WriteByte(byte(u))
			return
		}
		b.WriteByte(byte(u&0x7f | 0x80))
		u >>= 7
	}
}

func readVarInt(r io.ByteReader) (int, error) {
	var v uint32
	for i := 0; i < 5; i++ {
		c, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		v |= uint32(c&0x7f) << (7 * i)
		if c&0x80 == 0 {
			return int(int32(v)), nil
		}
	}
	return 0, errors.New("bad varint")
}

type byteReader struct{ r io.Reader }

func (b byteReader) ReadByte() (byte, error) {
	var x [1]byte
	_, err := io.ReadFull(b.r, x[:])
	return x[0], err
}

func minecraft(ctx context.Context, addr string) (Status, error) {
	host, portS, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(portS)
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return Status{}, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	var hs bytes.Buffer
	writeVarInt(&hs, 0)  // packet id: handshake
	writeVarInt(&hs, -1) // protocol version: any
	writeVarInt(&hs, len(host))
	hs.WriteString(host)
	binary.Write(&hs, binary.BigEndian, uint16(port))
	writeVarInt(&hs, 1) // next state: status
	var out bytes.Buffer
	writeVarInt(&out, hs.Len())
	out.Write(hs.Bytes())
	out.Write([]byte{1, 0}) // status request
	start := time.Now()
	if _, err := c.Write(out.Bytes()); err != nil {
		return Status{}, err
	}
	br := byteReader{c}
	if _, err := readVarInt(br); err != nil { // packet length
		return Status{}, err
	}
	if id, err := readVarInt(br); err != nil || id != 0 {
		return Status{}, fmt.Errorf("not a Minecraft server")
	}
	n, err := readVarInt(br)
	if err != nil || n <= 0 || n > 1<<20 {
		return Status{}, fmt.Errorf("not a Minecraft server")
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(c, raw); err != nil {
		return Status{}, err
	}
	ping := time.Since(start)
	var resp struct {
		Version struct {
			Name string `json:"name"`
		} `json:"version"`
		Players struct {
			Max    int `json:"max"`
			Online int `json:"online"`
			Sample []struct {
				Name string `json:"name"`
			} `json:"sample"`
		} `json:"players"`
		Description json.RawMessage `json:"description"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return Status{}, fmt.Errorf("odd answer from the server")
	}
	st := Status{Up: true, Players: resp.Players.Online, Max: resp.Players.Max, Version: resp.Version.Name, Ping: ping, MOTD: motd(resp.Description)}
	for _, p := range resp.Players.Sample {
		st.Names = append(st.Names, p.Name)
	}
	return st, nil
}

// motd flattens Minecraft's chat-component description to plain text.
func motd(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return stripCodes(s)
	}
	var comp struct {
		Text  string            `json:"text"`
		Extra []json.RawMessage `json:"extra"`
	}
	if json.Unmarshal(raw, &comp) != nil {
		return ""
	}
	out := comp.Text
	for _, e := range comp.Extra {
		out += motd(e)
	}
	return stripCodes(out)
}

func stripCodes(s string) string {
	var b strings.Builder
	skip := false
	for _, r := range s {
		if skip {
			skip = false
			continue
		}
		if r == '§' {
			skip = true
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// ---- Source A2S_INFO ----

var a2sInfo = append([]byte{0xff, 0xff, 0xff, 0xff, 'T'}, []byte("Source Engine Query\x00")...)

func source(ctx context.Context, addr string) (Status, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, "udp", addr)
	if err != nil {
		return Status{}, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		c.SetDeadline(dl)
	}
	start := time.Now()
	req := a2sInfo
	buf := make([]byte, 1400)
	for attempt := 0; attempt < 3; attempt++ {
		if _, err := c.Write(req); err != nil {
			return Status{}, err
		}
		n, err := c.Read(buf)
		if err != nil {
			return Status{}, err
		}
		b := buf[:n]
		if len(b) < 5 || !bytes.Equal(b[:4], []byte{0xff, 0xff, 0xff, 0xff}) {
			return Status{}, fmt.Errorf("odd answer from the server")
		}
		switch b[4] {
		case 'A': // challenge: repeat the request with it
			if len(b) < 9 {
				return Status{}, fmt.Errorf("odd answer from the server")
			}
			req = append(append([]byte{}, a2sInfo...), b[5:9]...)
			continue
		case 'I':
			st, err := parseInfo(b[5:])
			st.Ping = time.Since(start)
			return st, err
		}
		return Status{}, fmt.Errorf("odd answer from the server")
	}
	return Status{}, fmt.Errorf("the server kept asking for a challenge")
}

func parseInfo(b []byte) (Status, error) {
	if len(b) < 1 {
		return Status{}, fmt.Errorf("short answer")
	}
	b = b[1:] // protocol
	str := func() string {
		i := bytes.IndexByte(b, 0)
		if i < 0 {
			s := string(b)
			b = nil
			return s
		}
		s := string(b[:i])
		b = b[i+1:]
		return s
	}
	name, mapName, _, game := str(), str(), str(), str()
	if len(b) < 4 {
		return Status{}, fmt.Errorf("short answer")
	}
	b = b[2:] // app id
	players, max := int(b[0]), int(b[1])
	return Status{Up: true, Players: players, Max: max, MOTD: name, Map: mapName, Version: game}, nil
}
