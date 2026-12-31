package cmw

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func mustGetKey(t *testing.T, keyBytes []byte) crypto.Signer {
	var key map[string]string
	require.NoError(t, json.Unmarshal(keyBytes, &key))

	skey, err := getKey(key)
	require.NoError(t, err)

	return skey
}

func TestCMW_Signed_JSON_roundtrip_ok(t *testing.T) {
	tvs := []struct {
		name string
		v    string
	}{
		{
			"RFC 9999 Section 5.1 JSON record",
			`[
				"application/vnd.example.rats-conceptual-msg",
				"I0faVQ"
			]`,
		},
		{
			"RFC 9999 Section 5.6 JSON collection",
			`{
				"__cmwc_t": "tag:example.com,2024:another-composite-attester",
				"attester A": [
					"application/eat-ucs+json",
					"e30K",
					4
				],
				"attester B": [
					"application/eat-ucs+cbor",
					"oA",
					4
				]
			}`,
		},
	}

	skey := mustGetKey(t, testES256Key)

	for _, tv := range tvs {
		t.Run(tv.name, func(t *testing.T) {
			in, err := Decode([]byte(tv.v))
			require.NoError(t, err)

			got, err := in.SignJSON(jwa.ES256(), skey)
			assert.NoError(t, err)

			var out CMW
			err = out.VerifyJSON(jwa.ES256(), skey.Public(), got)
			assert.NoError(t, err)

			j, _ := out.MarshalJSON()
			assert.JSONEq(t, tv.v, string(j))
		})
	}
}

func TestCMW_Signed_JSON_MLDSA_roundtrip_ok(t *testing.T) {
	skey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)

	in := makeCMWCollection()
	j0, _ := in.MarshalJSON()

	got, err := in.SignJSON(jwa.MLDSA65(), skey)
	require.NoError(t, err)

	var out CMW
	err = out.VerifyJSON(jwa.MLDSA65(), skey.Public(), got)
	assert.NoError(t, err)

	j1, _ := out.MarshalJSON()
	assert.JSONEq(t, string(j0), string(j1))
}

func TestCMW_Signed_JSON_Verify_flattened_ok(t *testing.T) {
	tv := []byte(`{
		"payload": "WyJhcHBsaWNhdGlvbi92bmQueCIsICAiSTBmYVZRIl0",
		"protected": "eyJhbGciOiJFUzI1NiIsImN0eSI6ImFwcGxpY2F0aW9uL2Ntdytqc29uIn0",
		"signature": "R8KN4h18U6dLTsZWjawjAJs0tpXV-nog0jfTrQFPdqh2oNPivEL5N3ALuTRivalCXzI0XLZzCW7EUz_knmxr4Q"
	}`)

	pkey := mustGetKey(t, testES256Key).Public()

	var c CMW
	err := c.VerifyJSON(jwa.ES256(), pkey, tv)
	assert.NoError(t, err)
	assert.Equal(t, FormatJSONRecord, c.GetFormat())
}

func TestCMW_Signed_JSON_invalid_key(t *testing.T) {
	p256Key := mustGetKey(t, testES256Key)
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	rsa1024Key, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)

	tvs := []struct {
		name string
		alg  jwa.SignatureAlgorithm
		key  crypto.Signer
		e    string
	}{
		{"ES256 with P-384", jwa.ES256(), p384Key, "algorithm ES256 not supported for curve P-384"},
		{"ES384 with P-256", jwa.ES384(), p256Key, "algorithm ES384 not supported for curve P-256"},
		{"ES512 with P-256", jwa.ES512(), p256Key, "algorithm ES512 not supported for curve P-256"},
		{"PS256 with 1024-bit RSA", jwa.PS256(), rsa1024Key, "rsa modulus too small: got 1024 bits, need at least 2048"},
	}

	for _, tv := range tvs {
		t.Run(tv.name, func(t *testing.T) {
			_, err := makeCMWCollection().SignJSON(tv.alg, tv.key)
			assert.ErrorContains(t, err, tv.e)

			phdr := base64.RawURLEncoding.EncodeToString(
				[]byte(`{"alg":"` + tv.alg.String() + `","cty":"application/cmw+json"}`))

			var c CMW
			err = c.VerifyJSON(tv.alg, tv.key.Public(), []byte(phdr+".IQ.AA"))
			assert.ErrorContains(t, err, tv.e)
		})
	}
}

func TestCMW_Signed_JSON_Verify_failures(t *testing.T) {
	tvs := []struct {
		name string
		v    string
		e    string
	}{
		{
			"missing alg",
			// {"cty":"application/cmw+json"}
			"eyJjdHkiOiJhcHBsaWNhdGlvbi9jbXcranNvbiJ9.WyJhcHBsaWNhdGlvbi92bmQueCIsICAiSTBmYVZRIl0.sJxI6JScgldz3Vjgv31lpqMV-koWAdAGyAMS5wVF6IDgQDeA8VkItDZT9tK_OtAcRTfXDzLayf4yQcAvbmV5Bw",
			"missing mandatory alg parameter in signed-json-cmw protected headers",
		},
		{
			"alg does not match the supplied one",
			// {"alg":"ES384","cty":"application/cmw+json"}
			"eyJhbGciOiJFUzM4NCIsImN0eSI6ImFwcGxpY2F0aW9uL2Ntdytqc29uIn0.WyJhcHBsaWNhdGlvbi92bmQueCIsICAiSTBmYVZRIl0.sJxI6JScgldz3Vjgv31lpqMV-koWAdAGyAMS5wVF6IDgQDeA8VkItDZT9tK_OtAcRTfXDzLayf4yQcAvbmV5Bw",
			`"alg" "ES384" does not match verification algorithm`,
		},
		{
			"missing cty",
			// {"alg":"ES256"}
			"eyJhbGciOiJFUzI1NiJ9.WyJhcHBsaWNhdGlvbi92bmQueCIsICAiSTBmYVZRIl0.sJxI6JScgldz3Vjgv31lpqMV-koWAdAGyAMS5wVF6IDgQDeA8VkItDZT9tK_OtAcRTfXDzLayf4yQcAvbmV5Bw",
			"missing mandatory cty parameter in signed-json-cmw protected headers",
		},
		{
			"unexpected cty",
			// {"alg":"ES256","cty":"application/something+else"}
			"eyJhbGciOiJFUzI1NiIsImN0eSI6ImFwcGxpY2F0aW9uL3NvbWV0aGluZytlbHNlIn0.WyJhcHBsaWNhdGlvbi92bmQueCIsICAiSTBmYVZRIl0.sJxI6JScgldz3Vjgv31lpqMV-koWAdAGyAMS5wVF6IDgQDeA8VkItDZT9tK_OtAcRTfXDzLayf4yQcAvbmV5Bw",
			"unexpected content type in signed-json-cmw: application/something+else",
		},
		{
			"invalid signature",
			"eyJhbGciOiJFUzI1NiIsImN0eSI6ImFwcGxpY2F0aW9uL2Ntdytqc29uIn0.WyJhcHBsaWNhdGlvbi92bmQueCIsICAiSTBmYVZRIl0.AJxI6JScgldz3Vjgv31lpqMV-koWAdAGyAMS5wVF6IDgQDeA8VkItDZT9tK_OtAcRTfXDzLayf4yQcAvbmV5Bw",
			"signed-json-cmw signature verification failed",
		},
		{
			"missing payload and signature",
			"eyJhbGciOiJFUzI1NiIsImN0eSI6ImFwcGxpY2F0aW9uL2Ntdytqc29uIn0",
			"JSON decoding signed-json-cmw",
		},
		{
			"unsupported crit",
			// {"alg":"ES256","crit":["exp"],"cty":"application/cmw+json"}
			"eyJhbGciOiJFUzI1NiIsImNyaXQiOlsiZXhwIl0sImN0eSI6ImFwcGxpY2F0aW9uL2Ntdytqc29uIn0.WyJhcHBsaWNhdGlvbi92bmQueCIsICAiSTBmYVZRIl0.sJxI6JScgldz3Vjgv31lpqMV-koWAdAGyAMS5wVF6IDgQDeA8VkItDZT9tK_OtAcRTfXDzLayf4yQcAvbmV5Bw",
			`invalid "crit" header`,
		},
		{
			"unencoded payload (b64 is false)",
			// {"alg":"ES256","b64":false,"cty":"application/cmw+json"}
			`eyJhbGciOiJFUzI1NiIsImI2NCI6ZmFsc2UsImN0eSI6ImFwcGxpY2F0aW9uL2Ntdytqc29uIn0.["text/plain","AA"].sJxI6JScgldz3Vjgv31lpqMV-koWAdAGyAMS5wVF6IDgQDeA8VkItDZT9tK_OtAcRTfXDzLayf4yQcAvbmV5Bw`,
			`protected header has "b64":false but no "crit"`,
		},
		{
			"General JSON Serialization",
			// only Compact and Flattened are allowed (RFC 9999 Section 4.2)
			`{"payload":"IQ","signatures":[{"protected":"eyJhbGciOiJFUzI1NiJ9","signature":"AA"}]}`,
			"signatures member not allowed in Flattened JSON Serialization",
		},
		{
			"payload is not a CMW",
			"eyJhbGciOiJFUzI1NiIsImN0eSI6ImFwcGxpY2F0aW9uL2Ntdytqc29uIn0.IQ.mGTLvZmM7HFEKyhM0n4vFivlzCjrNMEfptuRLDX1iV6odnpKqfxA47EgHHS-Uv7ESetZrHswkEboQto3JSYkog",
			"JSON decoding signed-json-cmw payload: want JSON object or JSON array start symbols, got: 0x21",
		},
	}

	pkey := mustGetKey(t, testES256Key).Public()

	for _, tv := range tvs {
		t.Run(tv.name, func(t *testing.T) {
			var c CMW
			err := c.VerifyJSON(jwa.ES256(), pkey, []byte(tv.v))
			assert.ErrorContains(t, err, tv.e)
		})
	}
}
