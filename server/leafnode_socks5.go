// Copyright 2026 The NATS Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package server

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"time"
)

// isSOCKS5ProxyScheme returns true if the proxy URL scheme is a SOCKS5 one.
// With "socks5" the remote hostname is resolved locally and the proxy is asked
// to connect to the resulting IP. With "socks5h" the hostname is sent to the
// proxy, which resolves it.
func isSOCKS5ProxyScheme(scheme string) bool {
	return scheme == "socks5" || scheme == "socks5h"
}

// socks5ReplyError returns a human readable message for a SOCKS5 REP code.
func socks5ReplyError(rep byte) string {
	switch rep {
	case 1:
		return "general SOCKS server failure"
	case 2:
		return "connection not allowed by ruleset"
	case 3:
		return "network unreachable"
	case 4:
		return "host unreachable"
	case 5:
		return "connection refused"
	case 6:
		return "TTL expired"
	case 7:
		return "command not supported"
	case 8:
		return "address type not supported"
	}
	return fmt.Sprintf("unknown error code %d", rep)
}

// establishSOCKS5ProxyTunnel establishes a tunnel to targetHost (host:port) through
// a SOCKS5 proxy (RFC 1928), with optional username/password authentication (RFC 1929).
// An IP literal is sent as an IPv4 or IPv6 address, any other host is sent as a
// domain name for the proxy to resolve.
func establishSOCKS5ProxyTunnel(proxyURL, targetHost string, timeout time.Duration, username, password string) (net.Conn, error) {
	u, err := url.Parse(proxyURL)
	if err != nil {
		// This should not happen since proxy URL is validated during configuration parsing
		return nil, fmt.Errorf("unexpected proxy URL parse error (URL was pre-validated): %v", err)
	}

	host, portStr, err := net.SplitHostPort(targetHost)
	if err != nil {
		return nil, fmt.Errorf("socks5 proxy: invalid target %q: %v", targetHost, err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("socks5 proxy: invalid target port %q", portStr)
	}
	if username != _EMPTY_ && (len(username) > 255 || len(password) > 255) {
		return nil, fmt.Errorf("socks5 proxy: username and password must be at most 255 bytes")
	}

	var addr []byte
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			addr = append([]byte{0x01}, ip4...)
		} else {
			addr = append([]byte{0x04}, ip.To16()...)
		}
	} else {
		if host == _EMPTY_ || len(host) > 255 {
			return nil, fmt.Errorf("socks5 proxy: invalid target host length %d", len(host))
		}
		addr = append([]byte{0x03, byte(len(host))}, host...)
	}

	conn, err := natsDialTimeout("tcp", proxyDialAddress(u), timeout)
	if err != nil {
		return nil, fmt.Errorf("socks5 proxy: failed to connect to proxy: %v", err)
	}
	fail := func(format string, args ...any) (net.Conn, error) {
		conn.Close()
		return nil, fmt.Errorf("socks5 proxy: "+format, args...)
	}

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return fail("failed to set deadline: %v", err)
	}

	greeting := []byte{0x05, 0x01, 0x00}
	if username != _EMPTY_ {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	}
	if _, err := conn.Write(greeting); err != nil {
		return fail("failed to write greeting: %v", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fail("failed to read greeting reply: %v", err)
	}
	if resp[0] != 0x05 {
		return fail("unexpected version %d in greeting reply", resp[0])
	}
	switch resp[1] {
	case 0x00:
	case 0x02:
		if username == _EMPTY_ {
			return fail("proxy requires username/password authentication but no credentials were configured")
		}
		auth := make([]byte, 0, 3+len(username)+len(password))
		auth = append(auth, 0x01, byte(len(username)))
		auth = append(auth, username...)
		auth = append(auth, byte(len(password)))
		auth = append(auth, password...)
		if _, err := conn.Write(auth); err != nil {
			return fail("failed to write authentication request: %v", err)
		}
		if _, err := io.ReadFull(conn, resp[:]); err != nil {
			return fail("failed to read authentication reply: %v", err)
		}
		if resp[0] != 0x01 {
			return fail("unexpected version %d in authentication reply", resp[0])
		}
		if resp[1] != 0x00 {
			return fail("authentication failed")
		}
	case 0xFF:
		return fail("no acceptable authentication method")
	default:
		return fail("unsupported authentication method %d selected by proxy", resp[1])
	}

	req := make([]byte, 0, 3+len(addr)+2)
	req = append(req, 0x05, 0x01, 0x00)
	req = append(req, addr...)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := conn.Write(req); err != nil {
		return fail("failed to write CONNECT request: %v", err)
	}

	// Read exactly, directly from the conn, so no tunneled bytes are consumed.
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return fail("failed to read CONNECT reply: %v", err)
	}
	if hdr[0] != 0x05 {
		return fail("unexpected version %d in CONNECT reply", hdr[0])
	}
	if hdr[1] != 0x00 {
		return fail("CONNECT failed: %s", socks5ReplyError(hdr[1]))
	}
	var bndLen int
	switch hdr[3] {
	case 0x01:
		bndLen = 4
	case 0x04:
		bndLen = 16
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return fail("failed to read CONNECT reply: %v", err)
		}
		bndLen = int(l[0])
	default:
		return fail("unknown address type %d in CONNECT reply", hdr[3])
	}
	if _, err := io.ReadFull(conn, make([]byte, bndLen+2)); err != nil {
		return fail("failed to read CONNECT reply: %v", err)
	}

	if err := conn.SetDeadline(time.Time{}); err != nil {
		return fail("failed to clear deadline: %v", err)
	}
	return conn, nil
}
