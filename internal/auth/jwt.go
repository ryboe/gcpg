package auth

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// IDTokenSkewBuffer is the early-refresh skew window before JWT expiration.
const IDTokenSkewBuffer = 60 * time.Second

// ErrAudienceMismatch indicates an authorized_user OIDC id_token's aud claim
// is not listed in the Cloud Run relay's customAudiences.
var ErrAudienceMismatch = errors.New("OIDC id_token audience mismatch")

// JWTClaims holds the OIDC JWT payload fields validated by gcpg.
type JWTClaims struct {
	Iss           string `json:"iss"`
	Sub           string `json:"sub"`
	Aud           string `json:"aud"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	Iat           int64  `json:"iat"`
	Exp           int64  `json:"exp"`
}

// ParseJWTClaims decodes the payload segment of a compact JWS/JWT without
// logging or returning the raw token string in errors.
func ParseJWTClaims(token string) (JWTClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return JWTClaims{}, errors.New("malformed JWT structure")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return JWTClaims{}, fmt.Errorf("decode JWT payload: %w", err)
	}
	var claims JWTClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return JWTClaims{}, fmt.Errorf("unmarshal JWT payload: %w", err)
	}
	return claims, nil
}

// ValidateHumanIDToken verifies that an authorized_user OIDC id_token has a
// verified email, is unexpired beyond the 60s skew buffer, and matches one of
// the relay service's customAudiences.
func ValidateHumanIDToken(token string, customAudiences []string, now time.Time) (JWTClaims, error) {
	if token == "" {
		return JWTClaims{}, errors.New("OAuth token refresh did not return an id_token")
	}
	claims, err := ParseJWTClaims(token)
	if err != nil {
		return JWTClaims{}, fmt.Errorf("invalid OIDC id_token: %w", err)
	}
	if err := validateHumanIDTokenClaims(claims, customAudiences, now); err != nil {
		return JWTClaims{}, err
	}
	return claims, nil
}

func isGoogleOIDCIssuer(iss string) bool {
	return iss == "https://accounts.google.com" || iss == "accounts.google.com"
}

func validateHumanIDTokenClaims(claims JWTClaims, customAudiences []string, now time.Time) error {
	if !isGoogleOIDCIssuer(claims.Iss) {
		return fmt.Errorf("OIDC id_token issuer %q is not Google", claims.Iss)
	}
	if !claims.EmailVerified {
		return errors.New("OIDC id_token email_verified claim is false or missing")
	}
	if err := validatePrincipalEmail(claims.Email); err != nil {
		return fmt.Errorf("OIDC id_token email invalid: %w", err)
	}
	if !IsUnexpired(claims.Exp, now) {
		return errors.New("OIDC id_token is expired or within 60s skew window")
	}
	if !slices.Contains(customAudiences, claims.Aud) {
		return fmt.Errorf("%w: %q is not in relay customAudiences %v", ErrAudienceMismatch, claims.Aud, customAudiences)
	}
	return nil
}

// ValidateServiceAccountIDToken verifies that an exchanged service account OIDC
// id_token is issued by Google, unexpired beyond the 60s skew buffer, and
// matches serviceURI.
func ValidateServiceAccountIDToken(token, serviceURI string, now time.Time) (JWTClaims, error) {
	if token == "" {
		return JWTClaims{}, errors.New("token exchange did not return an id_token")
	}
	claims, err := ParseJWTClaims(token)
	if err != nil {
		return JWTClaims{}, fmt.Errorf("invalid service account id_token: %w", err)
	}
	if err := validateServiceAccountIDTokenClaims(claims, serviceURI, now); err != nil {
		return JWTClaims{}, err
	}
	return claims, nil
}

func validateServiceAccountIDTokenClaims(claims JWTClaims, serviceURI string, now time.Time) error {
	if !isGoogleOIDCIssuer(claims.Iss) {
		return fmt.Errorf("service account id_token issuer %q is not Google", claims.Iss)
	}
	if !IsUnexpired(claims.Exp, now) {
		return errors.New("service account id_token is expired or within 60s skew window")
	}
	if claims.Aud != serviceURI {
		return fmt.Errorf("service account id_token audience %q does not match %q", claims.Aud, serviceURI)
	}
	return nil
}

// IsUnexpired reports whether expUnix is strictly after now + IDTokenSkewBuffer.
func IsUnexpired(expUnix int64, now time.Time) bool {
	if expUnix <= 0 {
		return false
	}
	return time.Unix(expUnix, 0).After(now.Add(IDTokenSkewBuffer))
}

// ParseRSAPrivateKey parses a PKCS#8 or PKCS#1 PEM-encoded RSA private key.
func ParseRSAPrivateKey(pemStr string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("private_key is not valid PEM")
	}
	if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rsaKey, ok := key.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("PKCS#8 private_key is not RSA")
		}
		return rsaKey, nil
	}
	rsaKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse RSA private key: %w", err)
	}
	return rsaKey, nil
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid,omitzero"`
}

type saAssertionPayload struct {
	Iss            string `json:"iss"`
	Sub            string `json:"sub"`
	Aud            string `json:"aud"`
	Scope          string `json:"scope,omitzero"`
	TargetAudience string `json:"target_audience,omitzero"`
	Iat            int64  `json:"iat"`
	Exp            int64  `json:"exp"`
}

// SignServiceAccountJWT builds a self-signed RS256 JWT assertion for either an
// OAuth2 access token (scope != "") or an OIDC id_token (targetAudience != "").
func SignServiceAccountJWT(key *rsa.PrivateKey, keyID, clientEmail, tokenURI, scope, targetAudience string, now time.Time) (string, error) {
	hdrBytes, err := json.Marshal(jwtHeader{
		Alg: "RS256",
		Typ: "JWT",
		Kid: keyID,
	})
	if err != nil {
		return "", fmt.Errorf("marshal JWT header: %w", err)
	}
	iat := now.Unix()
	payloadBytes, err := json.Marshal(saAssertionPayload{
		Iss:            clientEmail,
		Sub:            clientEmail,
		Aud:            tokenURI,
		Scope:          scope,
		TargetAudience: targetAudience,
		Iat:            iat,
		Exp:            iat + 3600,
	})
	if err != nil {
		return "", fmt.Errorf("marshal JWT payload: %w", err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." +
		base64.RawURLEncoding.EncodeToString(payloadBytes)

	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", fmt.Errorf("sign RS256 JWT: %w", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}
