package receipt

import (
	"bytes"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	// MLDSA87PubKeySize is the FIPS 204 ML-DSA-87 public key length in bytes.
	MLDSA87PubKeySize = 2592
	// MLDSA87SigSize is the FIPS 204 ML-DSA-87 signature length in bytes.
	MLDSA87SigSize = 4627

	maxEnvelopeSignatures = 8
	maxEnvelopePayloadB64 = 1 << 20
	maxSignatureB64       = 8192
)

var (
	// ErrInvalidEnvelope indicates malformed, unsigned, or schema-invalid DSSE data.
	ErrInvalidEnvelope = errors.New("invalid or unsigned DSSE receipt envelope")
	// ErrSignatureFailed indicates ML-DSA-87 signature or SPIFFE keyid verification failed.
	ErrSignatureFailed = errors.New("DSSE signature verification failed")
)

// Signer abstracts DSSE PAE signing (e.g., Locksmith UDS amortized session leaf key).
type Signer interface {
	SignDSSE(pae []byte) (keyID string, sig []byte, err error)
}

// LocalMLDSA87Signer is an in-memory ML-DSA-87 DSSE signer bound to a single session SPIFFE URI.
type LocalMLDSA87Signer struct {
	KeyID string
	Priv  *mldsa.PrivateKey
}

// NewLocalMLDSA87Signer constructs a LocalMLDSA87Signer for the given BLPR session ID.
func NewLocalMLDSA87Signer(sessionID string, priv *mldsa.PrivateKey) (*LocalMLDSA87Signer, error) {
	if !ValidateSessionID(sessionID) {
		return nil, fmt.Errorf("invalid session ID %q", sessionID)
	}
	if priv == nil || priv.PublicKey().Parameters() != mldsa.MLDSA87() {
		return nil, errors.New("invalid ML-DSA-87 private key")
	}
	return &LocalMLDSA87Signer{
		KeyID: SessionKeyID(sessionID),
		Priv:  priv,
	}, nil
}

// SignDSSE signs a DSSE PAE buffer with the local ML-DSA-87 private key.
func (s *LocalMLDSA87Signer) SignDSSE(pae []byte) (string, []byte, error) {
	if s == nil || s.Priv == nil || s.Priv.PublicKey().Parameters() != mldsa.MLDSA87() {
		return "", nil, errors.New("uninitialized ML-DSA-87 signer")
	}
	if !keyIDRe.MatchString(s.KeyID) {
		return "", nil, fmt.Errorf("invalid SPIFFE keyid %q", s.KeyID)
	}
	sig, err := s.Priv.Sign(nil, pae, nil)
	if err != nil {
		return "", nil, fmt.Errorf("ML-DSA-87 sign failed: %w", err)
	}
	return s.KeyID, sig, nil
}

// PAE computes the DSSE Pre-Authentication Encoding per specification:
// "DSSEv1 " + len(type) + " " + type + " " + len(body) + " " + body
func PAE(payloadType string, payload []byte) []byte {
	prefix := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	out := make([]byte, 0, len(prefix)+len(payload))
	out = append(out, prefix...)
	out = append(out, payload...)
	return out
}

// SignEnvelope validates a BLPR Statement, serializes it, computes the DSSE PAE,
// and signs it with signer to produce a standards-compliant DSSEEnvelope.
func SignEnvelope(stmt *Statement, signer Signer) (*DSSEEnvelope, error) {
	if signer == nil {
		return nil, errors.New("signer is nil")
	}
	if err := ValidateStatement(stmt); err != nil {
		return nil, fmt.Errorf("validate statement: %w", err)
	}

	raw, err := json.Marshal(stmt)
	if err != nil {
		return nil, fmt.Errorf("marshal statement: %w", err)
	}

	pae := PAE(DSSEPayloadType, raw)
	keyID, sig, err := signer.SignDSSE(pae)
	if err != nil {
		return nil, fmt.Errorf("sign DSSE PAE: %w", err)
	}

	expectedKeyID := SessionKeyID(stmt.Predicate.Session.SessionID)
	if keyID != expectedKeyID || !keyIDRe.MatchString(keyID) {
		return nil, fmt.Errorf("signer keyid %q does not match statement session keyid %q", keyID, expectedKeyID)
	}
	if len(sig) != MLDSA87SigSize {
		return nil, fmt.Errorf("unexpected DSSE signature size %d (CNSA 2.0 requires %d-byte ML-DSA-87)", len(sig), MLDSA87SigSize)
	}

	env := &DSSEEnvelope{
		PayloadType: DSSEPayloadType,
		Payload:     base64.StdEncoding.EncodeToString(raw),
		Signatures: []DSSESignature{
			{
				KeyID: keyID,
				Sig:   base64.StdEncoding.EncodeToString(sig),
			},
		},
	}
	return env, nil
}

// ParseEnvelope strictly decodes JSON bytes into a DSSEEnvelope, rejecting unknown fields
// and trailing garbage per blpr-v1.schema.json (additionalProperties: false).
func ParseEnvelope(data []byte) (*DSSEEnvelope, error) {
	var env DSSEEnvelope
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing data after JSON envelope", ErrInvalidEnvelope)
	}
	return &env, nil
}

// DecodeUnverified decodes and schema-validates the Statement inside a DSSEEnvelope
// WITHOUT verifying its cryptographic signature. Use ONLY for read-only inspection (status).
func DecodeUnverified(env *DSSEEnvelope) (*Statement, []byte, error) {
	if env == nil || env.PayloadType != DSSEPayloadType || env.Payload == "" || len(env.Payload) > maxEnvelopePayloadB64 {
		return nil, nil, ErrInvalidEnvelope
	}
	raw, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: decode payload: %v", ErrInvalidEnvelope, err)
	}
	var stmt Statement
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&stmt); err != nil {
		return nil, nil, fmt.Errorf("%w: unmarshal statement: %v", ErrInvalidEnvelope, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, nil, fmt.Errorf("%w: trailing data in statement payload", ErrInvalidEnvelope)
	}
	if err := ValidateStatement(&stmt); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
	}
	return &stmt, raw, nil
}

// VerifyEnvelope strictly verifies a BLPR DSSEEnvelope against an ML-DSA-87 public key.
func VerifyEnvelope(env *DSSEEnvelope, pub *mldsa.PublicKey) (*Statement, error) {
	return VerifyEnvelopeWithStrict(env, pub, false)
}

// VerifyEnvelopeWithStrict strictly verifies a BLPR DSSEEnvelope against an ML-DSA-87 public key,
// additionally rejecting legacy SHA-256-only subjects when strictCNSA2 is true (or FABRIAL_CNSA2_STRICT=1).
func VerifyEnvelopeWithStrict(env *DSSEEnvelope, pub *mldsa.PublicKey, strictCNSA2 bool) (*Statement, error) {
	if pub == nil {
		return nil, fmt.Errorf("%w: nil ML-DSA-87 public key", ErrSignatureFailed)
	}
	if pub.Parameters() != mldsa.MLDSA87() {
		return nil, fmt.Errorf("%w: unsupported ML-DSA parameter set %v (CNSA 2.0 requires ML-DSA-87)", ErrSignatureFailed, pub.Parameters())
	}
	if err := ValidateEnvelope(env); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidEnvelope, err)
	}
	if len(env.Signatures) > maxEnvelopeSignatures {
		return nil, fmt.Errorf("%w: too many DSSE signatures (%d > %d)", ErrInvalidEnvelope, len(env.Signatures), maxEnvelopeSignatures)
	}

	stmt, raw, err := DecodeUnverified(env)
	if err != nil {
		return nil, err
	}
	if strictCNSA2 {
		for i, sub := range stmt.Subject {
			if !sha512HexRe.MatchString(sub.Digest["sha512"]) {
				return nil, fmt.Errorf("%w: subject[%d].digest.sha512 is required under --cnsa2-strict", ErrInvalidEnvelope, i)
			}
		}
	}

	expectedKeyID := SessionKeyID(stmt.Predicate.Session.SessionID)
	pae := PAE(env.PayloadType, raw)

	verified := false
	for _, s := range env.Signatures {
		if s.KeyID != expectedKeyID || len(s.Sig) == 0 || len(s.Sig) > maxSignatureB64 {
			continue
		}
		sigBytes, decErr := base64.StdEncoding.DecodeString(s.Sig)
		if decErr != nil || len(sigBytes) != MLDSA87SigSize {
			continue
		}
		if err := mldsa.Verify(pub, pae, sigBytes, nil); err == nil {
			verified = true
			break
		}
	}

	if !verified {
		return nil, fmt.Errorf("%w: no valid ML-DSA-87 signature matching %s", ErrSignatureFailed, expectedKeyID)
	}

	return stmt, nil
}
