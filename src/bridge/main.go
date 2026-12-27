//go:build linux

// Bridges a Box-selected HTTP CONNECT to AdGuard's transparent TCP proxy.
package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	entryPort = 39100
	firstExit = 39101
	lastExit  = 39355
)

var slots = struct {
	sync.Mutex
	next uint32
}{}

func main() {
	l, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(entryPort)))
	if err != nil {
		log.Fatal(err)
	}
	for {
		client, err := l.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go serve(client)
	}
}

func reserve(port string) (net.Listener, error) {
	slots.Lock()
	defer slots.Unlock()
	for range 64 {
		slots.next = slots.next%65534 + 1
		address := fmt.Sprintf("127.77.%d.%d", slots.next>>8, slots.next&255)
		l, err := net.Listen("tcp4", net.JoinHostPort(address, port))
		if err == nil {
			return l, nil
		}
	}
	return nil, fmt.Errorf("no free loopback address")
}

func serve(client net.Conn) {
	defer client.Close()
	client.SetReadDeadline(time.Now().Add(8 * time.Second))
	r := bufio.NewReaderSize(client, 8192)
	line, err := r.ReadSlice('\n')
	fields := strings.Fields(string(line))
	if err != nil || len(fields) != 3 || fields[0] != "CONNECT" {
		return
	}
	host, port, err := net.SplitHostPort(fields[1])
	if err != nil || host == "" || (port != "443" && port != "80") {
		io.WriteString(client, "HTTP/1.1 400 Bad Request\r\n\r\n")
		return
	}
	exit := 0
	headersComplete := false
	for range 32 {
		line, err := r.ReadSlice('\n')
		if err != nil {
			return
		}
		key, value, found := strings.Cut(string(line), ":")
		if found && strings.EqualFold(key, "X-Box-Exit") {
			exit, _ = strconv.Atoi(strings.TrimSpace(value))
		}
		if len(line) == 2 && line[0] == '\r' {
			headersComplete = true
			break
		}
	}
	if exit < firstExit || exit > lastExit || !headersComplete {
		io.WriteString(client, "HTTP/1.1 400 Bad Request\r\n\r\n")
		return
	}
	callback, err := reserve(port)
	if err != nil {
		io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer callback.Close()
	callback.(*net.TCPListener).SetDeadline(time.Now().Add(20 * time.Second))
	dialer := net.Dialer{
		Timeout: 4 * time.Second,
		Control: func(_, _ string, raw syscall.RawConn) error {
			var markError error
			err := raw.Control(func(fd uintptr) {
				markError = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, 0x4000000)
			})
			if err != nil {
				return err
			}
			return markError
		},
	}
	filter, err := dialer.Dial("tcp4", callback.Addr().String())
	if err != nil {
		// The callback is restricted to AdGuard. When filtering is off,
		// preserve the already selected Box outbound.
		upstream, err := socks(exit, host, port)
		if err != nil {
			io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			return
		}
		defer upstream.Close()
		io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n")
		client.SetReadDeadline(time.Time{})
		pipe(client, r, upstream)
		return
	}
	defer filter.Close()
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	client.SetReadDeadline(time.Time{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		outbound, err := callback.Accept()
		if err != nil {
			return
		}
		defer outbound.Close()
		upstream, err := socks(exit, host, port)
		if err != nil {
			return
		}
		defer upstream.Close()
		pipe(outbound, outbound, upstream)
	}()
	pipe(client, r, filter)
	// Keep the callback address reserved for this connection until its
	// filtered upstream is done.
	callback.Close()
	<-done
}

func pipe(left net.Conn, leftReader io.Reader, right net.Conn) {
	done := make(chan struct{})
	go func() {
		io.Copy(right, leftReader)
		right.(*net.TCPConn).CloseWrite()
		close(done)
	}()
	io.Copy(left, right)
	left.(*net.TCPConn).CloseWrite()
	left.SetReadDeadline(time.Now())
	<-done
}

func socks(exit int, host, port string) (net.Conn, error) {
	c, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(exit)), 5*time.Second)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			c.Close()
		}
	}()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return nil, err
	}
	var header [4]byte
	if _, err := io.ReadFull(c, header[:2]); err != nil || header[0] != 5 || header[1] != 0 {
		return nil, fmt.Errorf("SOCKS authentication negotiation failed")
	}
	request := []byte{5, 1, 0}
	ip := net.ParseIP(host)
	switch {
	case ip.To4() != nil:
		request = append(append(request, 1), ip.To4()...)
	case ip.To16() != nil:
		request = append(append(request, 4), ip.To16()...)
	case len(host) <= 255:
		request = append(append(request, 3, byte(len(host))), host...)
	default:
		return nil, fmt.Errorf("invalid target hostname")
	}
	targetPort, _ := strconv.Atoi(port)
	request = binary.BigEndian.AppendUint16(request, uint16(targetPort))
	if _, err := c.Write(request); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(c, header[:]); err != nil || header[0] != 5 || header[1] != 0 {
		return nil, fmt.Errorf("SOCKS CONNECT failed")
	}
	var rest int
	switch header[3] {
	case 1:
		rest = 4
	case 4:
		rest = 16
	case 3:
		if _, err := io.ReadFull(c, header[:1]); err != nil {
			return nil, err
		}
		rest = int(header[0])
	default:
		return nil, fmt.Errorf("invalid SOCKS address type")
	}
	if _, err := io.CopyN(io.Discard, c, int64(rest+2)); err != nil {
		return nil, err
	}
	c.SetDeadline(time.Time{})
	ok = true
	return c, nil
}
