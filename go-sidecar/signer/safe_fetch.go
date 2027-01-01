package signer

// Get DID documents, did:webvh logs and status lists from the web safely. The
// core decides what may be fetched: https only, public addresses only, one
// look-up whose addresses are all checked, no proxy, no redirect, one deadline
// and a size limit. This file makes the connection.

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// Network is how names are looked up and connections are made. The zero value
// uses the system's. Resolve and Dial are for a network of your own; Dial is
// only ever given an address that has passed the checks.
type Network struct {
	Resolve func(ctx context.Context, host string) ([]net.IP, error)
	Dial    func(ctx context.Context, network, address string) (net.Conn, error)
	// TLS is the base configuration for https. The server name is always the
	// host of the address, and certificates are always checked.
	TLS *tls.Config
}

func (n Network) addresses(ctx context.Context, host string) ([]string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []string{host}, nil
	}
	resolve := n.Resolve
	if resolve == nil {
		resolve = func(ctx context.Context, host string) ([]net.IP, error) {
			return net.DefaultResolver.LookupIP(ctx, "ip", host)
		}
	}
	found, err := resolve(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("the host could not be resolved: %w", err)
	}
	out := make([]string, len(found))
	for i, ip := range found {
		out[i] = ip.String()
	}
	return out, nil
}

// open connects to the first of the addresses that answers, then TLS when
// asked. The connection ends at ctx's deadline.
func (n Network) open(ctx context.Context, addresses []string, port int, host string, secure bool) (net.Conn, error) {
	dial := n.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	last := errors.New("no address was found")
	for _, address := range addresses {
		conn, err := dial(ctx, "tcp", net.JoinHostPort(address, strconv.Itoa(port)))
		if err != nil {
			last = err
			continue
		}
		if deadline, ok := ctx.Deadline(); ok {
			if err := conn.SetDeadline(deadline); err != nil {
				conn.Close()
				return nil, err
			}
		}
		if !secure {
			return conn, nil
		}
		config := n.TLS.Clone()
		if config == nil {
			config = &tls.Config{}
		}
		config.ServerName, config.InsecureSkipVerify = host, false
		if config.MinVersion < tls.VersionTLS12 {
			config.MinVersion = tls.VersionTLS12
		}
		wrapped := tls.Client(conn, config)
		if err := wrapped.HandshakeContext(ctx); err != nil {
			conn.Close()
			return nil, err
		}
		return wrapped, nil
	}
	return nil, last
}

// httpRefused is an answer the core does not take. status is 0 when there was
// no status to read.
type httpRefused struct {
	why    string
	status int
	// unusable: the server answered, and it is no document or log.
	unusable bool
}

// unusableAnswer reports whether err says that a server answered with no
// document or log, which is no failed fetch.
func unusableAnswer(err error) bool {
	var refused *httpRefused
	return errors.As(err, &refused) && refused.unusable
}

func (e *httpRefused) Error() string { return e.why }

// exchange sends request and reads the answer, which the core reads as it
// comes. Closing conn is the caller's.
func exchange(ctx context.Context, conn net.Conn, request []byte, kind string) (string, error) {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	slow := func(err error) error {
		if ctx.Err() != nil {
			return errors.New("it did not answer in time")
		}
		var timeout net.Error
		if errors.As(err, &timeout) && timeout.Timeout() {
			return errors.New("it did not answer in time")
		}
		return err
	}
	if _, err := conn.Write(request); err != nil {
		return "", slow(err)
	}
	var got []byte
	buffer := make([]byte, 64*1024)
	needed := 0
	for {
		n, err := conn.Read(buffer)
		got = append(got, buffer[:n]...)
		ended := errors.Is(err, io.EOF)
		if err != nil && !ended {
			return "", slow(err)
		}
		if !ended && len(got) < needed {
			continue
		}
		answer, ruleErr := identityRule(map[string]any{
			"fn": "httpAnswer", "kind": kind, "bytesB64": base64.StdEncoding.EncodeToString(got), "ended": ended,
		})
		if ruleErr != nil {
			return "", ruleErr
		}
		if why, ok := answer["refusal"]; ok {
			status := 0
			_ = json.Unmarshal(answer["status"], &status)
			_, unusable := answer["unusable"]
			return "", &httpRefused{why: textOf(why), status: status, unusable: unusable}
		}
		if text, ok := answer["text"]; ok {
			return textOf(text), nil
		}
		if ended {
			return "", errors.New("the answer ended early")
		}
		more := 0
		_ = json.Unmarshal(answer["more"], &more)
		needed = len(got) + min(more, 8<<20)
	}
}

func safeFetch(ctx context.Context, request map[string]any, kind string, networks []Network) (string, error) {
	var network Network
	if len(networks) > 0 {
		network = networks[0]
	}
	answer, err := identityRule(request)
	if err != nil {
		return "", err
	}
	if why, ok := answer["refusal"]; ok {
		return "", errors.New(textOf(why))
	}
	var at struct {
		Host    string `json:"host"`
		Port    int    `json:"port"`
		Request []byte `json:"request"`
		Seconds int    `json:"seconds"`
	}
	raw, err := json.Marshal(answer)
	if err != nil {
		return "", err
	}
	if err := json.Unmarshal(raw, &at); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(at.Seconds)*time.Second)
	defer cancel()
	found, err := network.addresses(ctx, at.Host)
	if err != nil {
		return "", err
	}
	allowed, err := identityRule(map[string]any{"fn": "addresses", "ips": found})
	if err != nil {
		return "", err
	}
	if why, ok := allowed["refusal"]; ok {
		return "", errors.New(textOf(why))
	}
	conn, err := network.open(ctx, found, at.Port, at.Host, true)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	return exchange(ctx, conn, at.Request, kind)
}

// SafeFetchJSON gets a JSON object at an https address, such as a status list:
// at most 5 MiB.
func SafeFetchJSON(ctx context.Context, url string, network ...Network) (map[string]any, error) {
	text, err := safeFetch(ctx, map[string]any{"fn": "fetchUrl", "kind": "statusList", "url": url}, "statusList", network)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		return nil, errors.New("status list is not valid JSON")
	}
	return out, nil
}

// SafeFetchDIDDocument gets the DID document of a did:web DID, as JSON text.
// hosts, when not empty, are the only hosts it may come from.
func SafeFetchDIDDocument(ctx context.Context, did string, hosts []string, network ...Network) ([]byte, error) {
	request := map[string]any{"fn": "fetchUrl", "kind": "document", "did": did}
	if len(hosts) > 0 {
		request["hosts"] = hosts
	}
	text, err := safeFetch(ctx, request, "document", network)
	return []byte(text), err
}

// SafeFetchDIDLog gets the log of a did:webvh DID. Verify it before use.
func SafeFetchDIDLog(ctx context.Context, did string, hosts []string, network ...Network) ([]byte, error) {
	request := map[string]any{"fn": "fetchUrl", "kind": "log", "did": did}
	if len(hosts) > 0 {
		request["hosts"] = hosts
	}
	text, err := safeFetch(ctx, request, "log", network)
	return []byte(text), err
}
