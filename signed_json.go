package cmw

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
)

// SignJSON produces a signed-json-cmw in JWS Compact Serialization.  See
// jws.WithKey for the supported keys.
func (o CMW) SignJSON(alg jwa.KeyAlgorithm, key any) ([]byte, error) {
	if err := checkKey(alg, key); err != nil {
		return nil, err
	}

	phdr := jws.NewHeaders()
	if err := phdr.Set(jws.ContentTypeKey, "application/cmw+json"); err != nil {
		return nil, err
	}

	payload, err := o.MarshalJSON()
	if err != nil {
		return nil, err
	}

	return jws.Sign(payload, jws.WithKey(alg, key, jws.WithProtectedHeaders(phdr)))
}

// VerifyJSON verifies a signed-json-cmw in JWS Compact or Flattened JSON
// Serialization and populates the target CMW from its payload.
func (o *CMW) VerifyJSON(alg jwa.KeyAlgorithm, key any, data []byte) error {
	compact, err := toCompactJWS(data)
	if err != nil {
		return fmt.Errorf("JSON decoding signed-json-cmw: %w", err)
	}

	msg, err := jws.Parse(compact, jws.WithCompact())
	if err != nil {
		return fmt.Errorf("JSON decoding signed-json-cmw: %w", err)
	}

	phdr := msg.Signatures()[0].ProtectedHeaders()

	if v, ok := phdr.ContentType(); ok {
		if v != "application/cmw+json" {
			return fmt.Errorf("unexpected content type in signed-json-cmw: %v", v)
		}
	} else {
		return errors.New("missing mandatory cty parameter in signed-json-cmw protected headers")
	}

	if _, ok := phdr.Algorithm(); !ok {
		return errors.New("missing mandatory alg parameter in signed-json-cmw protected headers")
	}

	if err := checkKey(alg, key); err != nil {
		return err
	}

	payload, err := jws.Verify(compact, jws.WithKey(alg, key))
	if err != nil {
		return fmt.Errorf("signed-json-cmw signature verification failed: %w", err)
	}

	if err := o.UnmarshalJSON(payload); err != nil {
		return fmt.Errorf("JSON decoding signed-json-cmw payload: %w", err)
	}

	return nil
}

var curves = map[jwa.KeyAlgorithm]elliptic.Curve{
	jwa.ES256(): elliptic.P256(),
	jwa.ES384(): elliptic.P384(),
	jwa.ES512(): elliptic.P521(),
}

// checkKey rejects keys not suitable for alg.  jwx validates the key itself but
// not that the curve matches the algorithm (see RFC 7518 Section 3.4).
func checkKey(alg jwa.KeyAlgorithm, key any) error {
	if s, ok := key.(crypto.Signer); ok {
		key = s.Public()
	}

	pub, err := jwk.PublicRawKeyOf(key)
	if err != nil {
		return fmt.Errorf("invalid key: %w", err)
	}

	if k, ok := pub.(*ecdsa.PublicKey); ok && k.Curve != curves[alg] {
		return fmt.Errorf("algorithm %v not supported for curve %s", alg, k.Params().Name)
	}

	return nil
}

// toCompactJWS converts a JWS in Flattened JSON Serialization (RFC 7515 Section
// 7.2.2) to Compact Serialization (RFC 7515 Section 7.1).
func toCompactJWS(data []byte) ([]byte, error) {
	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		return data, nil
	}

	var f struct {
		Protected  string          `json:"protected"`
		Payload    string          `json:"payload"`
		Signature  string          `json:"signature"`
		Signatures json.RawMessage `json:"signatures"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, err
	}

	if f.Signatures != nil {
		return nil, errors.New("signatures member not allowed in Flattened JSON Serialization")
	}

	return []byte(f.Protected + "." + f.Payload + "." + f.Signature), nil
}
