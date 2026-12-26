// Package probe asks a TLS server which key exchange groups it really uses.
//
// Each group gets its own connection that offers only that group. A further
// connection offers all of them to see which one the server prefers, and a
// normal crypto/tls handshake confirms the result.
//
// Experimental. Not audited. Not for production use.
package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"quantalens/internal/wire"
)

// Version is the version of QuantaLens.
const Version = "0.1.0-dev"

// Options limit a scan.
type Options struct {
	Timeout     time.Duration // for each connection, dial included
	Concurrency int           // targets scanned at the same time
}

// Target is one server to scan.
type Target struct{ Host, Port string }

func (t Target) String() string { return net.JoinHostPort(t.Host, t.Port) }

// ParseTarget reads HOST:PORT. An IPv6 address needs brackets.
func ParseTarget(s string) (Target, error) {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return Target{}, fmt.Errorf("target %q is not HOST:PORT", s)
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 {
		return Target{}, fmt.Errorf("target %q: port must be a number from 1 to 65535", s)
	}
	invalid := func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) || r == '/' }
	if host == "" || len(host) > 255 || strings.ContainsFunc(host, invalid) {
		return Target{}, fmt.Errorf("target %q: bad host name", s)
	}
	return Target{Host: host, Port: port}, nil
}

// Status is what the connection for one group showed.
type Status string

const (
	// Supported: a ServerHello selected the group with a share of the right
	// length. Nothing else counts.
	Supported Status = "supported"
	// Refused: the server said no with an alert or an older TLS version.
	Refused Status = "refused"
	// Unknown: no usable answer, for example a timeout or garbage.
	Unknown Status = "unknown"
)

// GroupResult is the outcome for one group.
type GroupResult struct {
	Name     string `json:"name"`
	ID       uint16 `json:"id"`
	Hybrid   bool   `json:"hybrid"`
	Status   Status `json:"status"`
	ShareLen int    `json:"share_len,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// Preference is what the connection that offered all groups showed.
type Preference struct {
	Group   string `json:"group,omitempty"`               // the group the server picked
	Retry   bool   `json:"hello_retry_request,omitempty"` // it was named by a HelloRetryRequest
	Refused bool   `json:"refused,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

// Result is everything known about one target.
type Result struct {
	Target         string        `json:"target"`
	Address        string        `json:"address,omitempty"` // the address that was connected to
	Class          Class         `json:"class"`
	PreferredGroup string        `json:"preferred_group,omitempty"`
	Conflict       bool          `json:"conflict"`
	Reason         string        `json:"reason,omitempty"`
	Groups         []GroupResult `json:"groups"`
	Preference     Preference    `json:"preference"`
	Confirm        Confirm       `json:"confirm"`
}

// ScanAll scans the targets and returns the results in the same order.
func ScanAll(ctx context.Context, targets []Target, options Options) []Result {
	results := make([]Result, len(targets))
	slots := make(chan struct{}, max(options.Concurrency, 1))
	var running sync.WaitGroup
	for i, target := range targets {
		slots <- struct{}{}
		running.Go(func() {
			defer func() { <-slots }()
			results[i] = Scan(ctx, target, options)
		})
	}
	running.Wait()
	return results
}

// Scan asks one target. Its connections run one after another.
func Scan(ctx context.Context, target Target, options Options) Result {
	s := &scanner{target: target, timeout: options.Timeout}
	result := Result{Target: target.String()}
	for _, group := range wire.Groups() {
		response, err := s.exchange(ctx, []uint16{group.ID}, []uint16{group.ID})
		result.Groups = append(result.Groups, judge(group, response, err))
	}
	result.Preference = s.preference(ctx)
	result.Confirm = s.confirm(ctx)
	result.Address = s.address
	verdict := classify(result.Groups, result.Preference, result.Confirm)
	result.Class, result.PreferredGroup = verdict.class, verdict.preferred
	result.Conflict, result.Reason = verdict.conflict, verdict.reason
	return result
}

// scanner holds what the connections to one target share.
type scanner struct {
	target  Target
	timeout time.Duration
	// address is where the first connection went. The later ones go there too,
	// so that a name with several addresses does not mix several servers.
	address string
}

func (s *scanner) dialAddress() string {
	if s.address != "" {
		return s.address
	}
	return s.target.String()
}

// exchange sends one ClientHello and reads the first answer.
func (s *scanner) exchange(ctx context.Context, offer, shares []uint16) (wire.Response, error) {
	hello, err := wire.ClientHello(s.target.Host, offer, shares)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", s.dialAddress())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	s.address = conn.RemoteAddr().String()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	// The deadline covers the time limit. This covers a cancelled scan.
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	if _, err := conn.Write(hello); err != nil {
		return nil, ended(ctx, err)
	}
	response, err := wire.ReadResponse(conn)
	if err != nil {
		return nil, ended(ctx, err)
	}
	return response, nil
}

// ended replaces the error of a connection that was closed because ctx ended
// with the reason why it ended.
func ended(ctx context.Context, err error) error {
	if errors.Is(err, net.ErrClosed) && ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// refusals are the alerts with which a server says that it will not use what
// was offered (RFC 8446 section 6.2). Any other alert proves nothing.
var refusals = []uint8{
	40, // handshake_failure
	70, // protocol_version
	71, // insufficient_security
}

// judge turns the answer to a one group ClientHello into the group's status.
func judge(group wire.Group, response wire.Response, err error) GroupResult {
	result := GroupResult{Name: group.Name, ID: group.ID, Hybrid: group.Hybrid, Status: Unknown}
	if err != nil {
		result.Detail = describe(err)
		return result
	}
	switch answer := response.(type) {
	case wire.Alert:
		result.Detail = alertText(answer.Code)
		if slices.Contains(refusals, answer.Code) {
			result.Status = Refused
		}
	case wire.HelloRetry:
		result.Detail = "HelloRetryRequest, which is no proof"
	case wire.ServerHello:
		result.ShareLen = answer.ShareLen
		switch {
		case answer.Version != tls.VersionTLS13:
			result.Status = Refused
			result.Detail = "server answered with " + tls.VersionName(answer.Version)
		case answer.Group == 0:
			result.Detail = "ServerHello without a key share"
		case answer.Group != group.ID:
			result.Detail = fmt.Sprintf("ServerHello selects group 0x%04x, which was not offered", answer.Group)
		case answer.ShareLen != group.ServerShare:
			result.Detail = fmt.Sprintf("share of %d bytes, want %d", answer.ShareLen, group.ServerShare)
		default:
			result.Status = Supported
		}
	}
	return result
}

// preferenceShares are the groups that get a key share when all are offered,
// the same two that a Go client sends.
var preferenceShares = []uint16{wire.X25519MLKEM768, wire.X25519}

func (s *scanner) preference(ctx context.Context) Preference {
	var offer []uint16
	for _, group := range wire.Groups() {
		offer = append(offer, group.ID)
	}
	response, err := s.exchange(ctx, offer, preferenceShares)
	if err != nil {
		return Preference{Detail: describe(err)}
	}
	switch answer := response.(type) {
	case wire.Alert:
		return Preference{Refused: slices.Contains(refusals, answer.Code), Detail: alertText(answer.Code)}
	case wire.HelloRetry:
		// A retry may only ask for an offered group that has no share yet.
		group, known := wire.Lookup(answer.Group)
		if !known || slices.Contains(preferenceShares, answer.Group) {
			return Preference{Detail: fmt.Sprintf("HelloRetryRequest for group 0x%04x", answer.Group)}
		}
		return Preference{Group: group.Name, Retry: true}
	case wire.ServerHello:
		if answer.Version != tls.VersionTLS13 {
			return Preference{Refused: true, Detail: "server answered with " + tls.VersionName(answer.Version)}
		}
		group, known := wire.Lookup(answer.Group)
		if !known || !slices.Contains(preferenceShares, answer.Group) || answer.ShareLen != group.ServerShare {
			return Preference{Detail: fmt.Sprintf("ServerHello with group 0x%04x and a share of %d bytes",
				answer.Group, answer.ShareLen)}
		}
		return Preference{Group: group.Name}
	}
	return Preference{Detail: "unexpected answer"}
}

func alertText(code uint8) string {
	return fmt.Sprintf("alert %d (%s)", code, strings.TrimPrefix(tls.AlertError(code).Error(), "tls: "))
}

// describe makes a short, printable text of an error. Parts of it can come from
// the server, so control characters are removed.
func describe(err error) string {
	var netErr net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "connection closed before an answer"
	}
	// A socket error names both ends, and the local port differs on every
	// connection. Leave the addresses out: equal scans must read the same.
	message := err.Error()
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Err != nil {
		message = opErr.Op + ": " + opErr.Err.Error()
	}
	text := strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, message)
	if len(text) > 200 {
		text = strings.ToValidUTF8(text[:200], "") + "..."
	}
	return text
}
