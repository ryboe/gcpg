package tunnel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/ryboe/gcpg/internal/pgoptions"
	"github.com/ryboe/gcpg/internal/shellquote"
)

const (
	pgSSLRequestCode    uint32 = 0x04d2162f // 80877103
	pgGSSENCRequestCode uint32 = 0x04d21630 // 80877104
	pgCancelRequestCode uint32 = 0x04d2162e // 80877102
	pgProtocolV3Mask    uint32 = 0xffff0000
	pgProtocolV3Major   uint32 = 0x00030000

	pgMinStartupLen        uint32 = 8
	pgMaxStartupLen        uint32 = 10000
	pgMinCancelRequestLen  uint32 = 16  // 4-byte length + 4-byte code + 4-byte PID + >=4-byte key (PG <=17 uses 16)
	pgMaxCancelRequestLen  uint32 = 268 // PG 18+ protocol 3.2 allows 4..256-byte cancel keys (12 + 256)
	maxPreStartupProbes           = 2
	DefaultGreetingTimeout        = 5 * time.Second
	errorWriteTimeout             = 2 * time.Second
)

// ErrStartupUserMismatch indicates a Postgres StartupMessage requested a user
// different from the tunnel's authenticated IAM principal.
var ErrStartupUserMismatch = errors.New("startup user mismatch")

// ValidatePostgresGreeting inspects the initial bytes on a local 127.0.0.1 TCP
// connection before dialing Cloud Run or the database. It responds 'N' locally
// to up to 2 pre-startup probes (SSLRequest / GSSENCRequest) so sslmode=prefer
// clients connect cleanly, then verifies the next 8 bytes are a valid Postgres
// v3 StartupMessage or CancelRequest header.
func ValidatePostgresGreeting(conn net.Conn, timeout time.Duration) ([8]byte, error) {
	raw, err := ReadPostgresGreeting(conn, timeout, "", nil)
	if err != nil {
		return [8]byte{}, err
	}
	var hdr [8]byte
	copy(hdr[:], raw)
	return hdr, nil
}

// ReadPostgresGreeting validates the Postgres v3 greeting and buffers the full
// CancelRequest (16..268 bytes) under timeout before dialing upstream. When
// expectedUser or startupOpts are configured on a StartupMessage, it also
// buffers the full StartupMessage, verifies its "user" parameter matches
// expectedUser, and injects startupOpts as GUC startup parameters.
func ReadPostgresGreeting(conn net.Conn, timeout time.Duration, expectedUser string, startupOpts []pgoptions.Pair) ([]byte, error) {
	if timeout <= 0 {
		timeout = DefaultGreetingTimeout
	}
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, fmt.Errorf("set greeting read deadline: %w", err)
	}
	defer func() {
		_ = conn.SetReadDeadline(time.Time{})
	}()

	hdr, err := readGreetingHeader(conn)
	if err != nil {
		return nil, err
	}
	if isCancelRequestHeader(hdr) {
		return readFullGreetingPacket(conn, hdr)
	}
	if expectedUser == "" && len(startupOpts) == 0 {
		out := make([]byte, len(hdr))
		copy(out, hdr[:])
		return out, nil
	}

	msg, err := readFullGreetingPacket(conn, hdr)
	if err != nil {
		return nil, err
	}
	if expectedUser != "" {
		user, err := ParseStartupUser(msg[8:])
		if err != nil {
			writePostgresErrorResponse(conn, "08P01", "gcpg: malformed PostgreSQL startup message")
			return nil, err
		}
		if user != expectedUser {
			msgText := fmt.Sprintf("gcpg: rejected connection for user %q; this tunnel authenticates as IAM user %q",
				shellquote.Sanitize(user), shellquote.Sanitize(expectedUser))
			writePostgresErrorResponse(conn, "28000", msgText)
			return nil, fmt.Errorf("%w: got %q, want %q", ErrStartupUserMismatch, user, expectedUser)
		}
	}
	if len(startupOpts) > 0 {
		rewritten, err := InjectStartupOptions(msg, startupOpts)
		if err != nil {
			writePostgresErrorResponse(conn, "08P01", "gcpg: "+err.Error())
			return nil, err
		}
		return rewritten, nil
	}
	return msg, nil
}

func readGreetingHeader(conn net.Conn) ([8]byte, error) {
	var hdr [8]byte
	for probes := 0; ; {
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return [8]byte{}, fmt.Errorf("read Postgres greeting header: %w", err)
		}
		length := binary.BigEndian.Uint32(hdr[0:4])
		code := binary.BigEndian.Uint32(hdr[4:8])

		if isPreStartupProbe(length, code) {
			probes++
			if probes > maxPreStartupProbes {
				return [8]byte{}, errors.New("too many pre-startup SSL/GSSENC probes")
			}
			if _, err := conn.Write([]byte{'N'}); err != nil {
				return [8]byte{}, fmt.Errorf("write pre-startup refusal: %w", err)
			}
			continue
		}

		if err := ValidateStartupHeader(hdr); err != nil {
			return [8]byte{}, err
		}
		return hdr, nil
	}
}

func readFullGreetingPacket(conn net.Conn, hdr [8]byte) ([]byte, error) {
	totalLen := int(binary.BigEndian.Uint32(hdr[0:4]))
	msg := make([]byte, totalLen)
	copy(msg[:8], hdr[:])
	if totalLen > 8 {
		if _, err := io.ReadFull(conn, msg[8:]); err != nil {
			return nil, fmt.Errorf("read Postgres startup payload: %w", err)
		}
	}
	return msg, nil
}

// ParseStartupUser parses NUL-terminated key/value pairs from a Postgres v3
// StartupMessage parameter block and returns the "user" parameter value.
func ParseStartupUser(params []byte) (string, error) {
	pairs, err := parseStartupParams(params)
	if err != nil {
		return "", err
	}
	var user string
	for _, p := range pairs {
		if p.Key == "user" {
			user = p.Value
		}
	}
	if user == "" {
		return "", errors.New("startup message missing required user parameter")
	}
	return user, nil
}

// InjectStartupOptions rewrites a Postgres v3 StartupMessage to include opts as
// startup GUC key/value parameters, replacing any earlier client-supplied value
// for the same GUC key (case-insensitive) and updating the message length.
func InjectStartupOptions(msg []byte, opts []pgoptions.Pair) ([]byte, error) {
	if len(opts) == 0 {
		return msg, nil
	}
	if len(msg) < 9 {
		return nil, errors.New("malformed PostgreSQL startup message")
	}
	existing, err := parseStartupParams(msg[8:])
	if err != nil {
		return nil, fmt.Errorf("malformed PostgreSQL startup message: %w", err)
	}

	overrides := make(map[string]struct{}, len(opts))
	for _, o := range opts {
		overrides[strings.ToLower(o.Key)] = struct{}{}
	}

	var buf bytes.Buffer
	buf.Write(msg[:8]) // placeholder length + original protocol version
	for _, p := range existing {
		if _, replaced := overrides[strings.ToLower(p.Key)]; replaced {
			continue
		}
		writeStartupParam(&buf, p.Key, p.Value)
	}
	for _, o := range opts {
		writeStartupParam(&buf, o.Key, o.Value)
	}
	buf.WriteByte(0)

	out := buf.Bytes()
	if uint32(len(out)) > pgMaxStartupLen {
		return nil, fmt.Errorf("startup message with pg_options exceeds %d-byte PostgreSQL limit", pgMaxStartupLen)
	}
	binary.BigEndian.PutUint32(out[0:4], uint32(len(out)))
	return out, nil
}

func writeStartupParam(b *bytes.Buffer, key, val string) {
	b.WriteString(key)
	b.WriteByte(0)
	b.WriteString(val)
	b.WriteByte(0)
}

func parseStartupParams(params []byte) ([]pgoptions.Pair, error) {
	if len(params) == 0 || params[len(params)-1] != 0 {
		return nil, errors.New("startup parameter block missing trailing NUL terminator")
	}
	var pairs []pgoptions.Pair
	terminated := false
	for i := 0; i < len(params); {
		if params[i] == 0 {
			if i != len(params)-1 {
				return nil, errors.New("unexpected trailing bytes after startup parameter terminator")
			}
			terminated = true
			break
		}
		keyEnd := bytes.IndexByte(params[i:], 0)
		if keyEnd < 0 {
			return nil, errors.New("unterminated startup parameter key")
		}
		key := string(params[i : i+keyEnd])
		i += keyEnd + 1
		if i >= len(params) {
			return nil, errors.New("startup parameter key missing value")
		}
		valEnd := bytes.IndexByte(params[i:], 0)
		if valEnd < 0 {
			return nil, errors.New("unterminated startup parameter value")
		}
		val := string(params[i : i+valEnd])
		i += valEnd + 1
		pairs = append(pairs, pgoptions.Pair{Key: key, Value: val})
	}
	if !terminated {
		return nil, errors.New("startup parameter block missing trailing NUL terminator")
	}
	return pairs, nil
}

func buildPostgresErrorResponse(sqlstate, message string) []byte {
	var body bytes.Buffer
	writePGErrorField(&body, 'S', "FATAL")
	writePGErrorField(&body, 'V', "FATAL")
	writePGErrorField(&body, 'C', sqlstate)
	writePGErrorField(&body, 'M', shellquote.Sanitize(message))
	body.WriteByte(0)

	msgLen := 4 + body.Len()
	out := make([]byte, 1+msgLen)
	out[0] = 'E'
	binary.BigEndian.PutUint32(out[1:5], uint32(msgLen))
	copy(out[5:], body.Bytes())
	return out
}

func writePGErrorField(b *bytes.Buffer, code byte, val string) {
	b.WriteByte(code)
	b.WriteString(val)
	b.WriteByte(0)
}

func writePostgresErrorResponse(conn net.Conn, sqlstate, message string) {
	_ = conn.SetWriteDeadline(time.Now().Add(errorWriteTimeout))
	defer func() {
		_ = conn.SetWriteDeadline(time.Time{})
	}()
	_, _ = conn.Write(buildPostgresErrorResponse(sqlstate, message))
}

func isPreStartupProbe(length, code uint32) bool {
	return length == 8 && (code == pgSSLRequestCode || code == pgGSSENCRequestCode)
}

func isCancelRequestHeader(hdr [8]byte) bool {
	length := binary.BigEndian.Uint32(hdr[0:4])
	code := binary.BigEndian.Uint32(hdr[4:8])
	return length >= pgMinCancelRequestLen && length <= pgMaxCancelRequestLen && code == pgCancelRequestCode
}

func isCancelRequestMessage(raw []byte) bool {
	if len(raw) < 8 {
		return false
	}
	var hdr [8]byte
	copy(hdr[:], raw[:8])
	return isCancelRequestHeader(hdr)
}

// ValidateStartupHeader verifies an 8-byte Postgres StartupMessage or CancelRequest header.
func ValidateStartupHeader(hdr [8]byte) error {
	length := binary.BigEndian.Uint32(hdr[0:4])
	code := binary.BigEndian.Uint32(hdr[4:8])

	if isCancelRequestHeader(hdr) {
		return nil
	}
	if length >= pgMinStartupLen && length <= pgMaxStartupLen && (code&pgProtocolV3Mask) == pgProtocolV3Major {
		return nil
	}
	return fmt.Errorf("rejected non-Postgres connection greeting (length=%d, code=0x%08x)", length, code)
}
