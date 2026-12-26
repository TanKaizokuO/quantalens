package probe

import (
	"context"
	"crypto/tls"
	"net"
)

// Confirm is what a normal crypto/tls handshake showed. The certificate is not
// verified: this only observes.
type Confirm struct {
	Completed     bool   `json:"completed"`
	Version       string `json:"version,omitempty"`
	Group         string `json:"group,omitempty"`
	CertSignature string `json:"certificate_signature,omitempty"`
	CertKey       string `json:"certificate_key,omitempty"`
	Error         string `json:"error,omitempty"`

	versionID uint16
	groupID   tls.CurveID
}

// confirmGroups is what a Go client offers by default. It is written out so
// that a GODEBUG setting cannot take the hybrid groups away unnoticed.
var confirmGroups = []tls.CurveID{
	tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024,
	tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521,
}

// groupName is the name the scanner uses for a group.
func groupName(id tls.CurveID) string {
	switch id {
	case 0:
		return "" // no (EC)DHE, for example static RSA in TLS 1.2
	case tls.CurveP256:
		return "secp256r1"
	case tls.CurveP384:
		return "secp384r1"
	case tls.CurveP521:
		return "secp521r1"
	}
	return id.String()
}

func (s *scanner) confirm(ctx context.Context) Confirm {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	dialer := tls.Dialer{
		NetDialer: &net.Dialer{},
		Config: &tls.Config{
			ServerName: s.target.Host,
			// Observation only: the question is what the server negotiates,
			// not whether it is who it says. No data is sent.
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS10, // to see servers without TLS 1.3
			CurvePreferences:   confirmGroups,
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp", s.dialAddress())
	if err != nil {
		return Confirm{Error: describe(err)}
	}
	defer conn.Close()
	state := conn.(*tls.Conn).ConnectionState()
	confirm := Confirm{
		Completed: true,
		Version:   tls.VersionName(state.Version),
		Group:     groupName(state.CurveID),
		versionID: state.Version,
		groupID:   state.CurveID,
	}
	if len(state.PeerCertificates) > 0 {
		certificate := state.PeerCertificates[0]
		confirm.CertSignature = certificate.SignatureAlgorithm.String()
		confirm.CertKey = certificate.PublicKeyAlgorithm.String()
	}
	return confirm
}
