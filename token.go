package vigilia

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"uuid"
)

// SigningKey specifies a key ID and algorithm. Use EdDSA with an Ed25519
// private key for issuance (public keys for verification), or HS256 with a
// securely generated secret of at least 32 bytes.
type SigningKey struct {
	ID        string
	Algorithm string
	Key       any
}

type TokenConfig struct {
	Issuer, Audience               string
	SigningKey                     SigningKey
	VerificationKeys               []SigningKey
	AccessLifetime, ClockTolerance time.Duration
	MaxTokenBytes                  int
}

type TokenPair struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
}

type tokenManager struct {
	config TokenConfig
	keys   map[string]SigningKey
	clock  func() time.Time
}

func verifyKey(key SigningKey, signing bool) (SigningKey, error) {
	if key.ID == "" || len(key.ID) > 128 {
		return SigningKey{}, fmt.Errorf("invalid JWT key ID")
	}
	switch key.Algorithm {
	case "HS256":
		b, ok := key.Key.([]byte)
		if !ok || len(b) < 32 {
			return SigningKey{}, fmt.Errorf("HS256 requires at least 32 random bytes")
		}
		key.Key = append([]byte(nil), b...)
	case "EdDSA":
		switch k := key.Key.(type) {
		case ed25519.PrivateKey:
			if len(k) != ed25519.PrivateKeySize {
				return SigningKey{}, fmt.Errorf("invalid Ed25519 private key")
			}
			if signing {
				key.Key = append(ed25519.PrivateKey(nil), k...)
			} else {
				key.Key = k.Public()
			}
		case ed25519.PublicKey:
			if signing || len(k) != ed25519.PublicKeySize {
				return SigningKey{}, fmt.Errorf("invalid Ed25519 signing or verification key")
			}
			key.Key = append(ed25519.PublicKey(nil), k...)
		default:
			return SigningKey{}, fmt.Errorf("invalid Ed25519 key")
		}
	default:
		return SigningKey{}, fmt.Errorf("unsupported JWT algorithm")
	}
	return key, nil
}

func newTokenManager(conf TokenConfig, clock func() time.Time) (*tokenManager, error) {
	if conf.Issuer == "" || conf.Audience == "" || conf.AccessLifetime < time.Second || conf.ClockTolerance < 0 || conf.MaxTokenBytes < 256 {
		return nil, fmt.Errorf("invalid JWT configuration")
	}
	key, err := verifyKey(conf.SigningKey, true)
	if err != nil {
		return nil, err
	}
	conf.SigningKey = key
	verification, err := verifyKey(key, false)
	if err != nil {
		return nil, err
	}
	keys := map[string]SigningKey{key.ID: verification}
	for _, input := range conf.VerificationKeys {
		k, err := verifyKey(input, false)
		if err != nil {
			return nil, err
		}
		if _, exists := keys[k.ID]; exists {
			return nil, fmt.Errorf("duplicate JWT key ID %q", k.ID)
		}
		keys[k.ID] = k
	}
	return &tokenManager{config: conf, keys: keys, clock: clock}, nil
}

var reservedClaims = map[string]bool{"iss": true, "aud": true, "sub": true, "sid": true, "jti": true, "iat": true, "exp": true, "nbf": true, "token_use": true}

func (m *tokenManager) issue(userID, sessionID string, custom map[string]any, now, expires time.Time) (string, error) {
	claims := jwt.MapClaims{}
	for k, v := range custom {
		if reservedClaims[k] {
			return "", fmt.Errorf("custom claim %q is reserved", k)
		}
		claims[k] = v
	}
	claims["iss"] = m.config.Issuer
	claims["aud"] = []string{m.config.Audience}
	claims["sub"] = userID
	claims["sid"] = sessionID
	claims["jti"] = uuid.NewV7().String()
	claims["iat"] = now.Unix()
	claims["exp"] = expires.Unix()
	claims["token_use"] = "access"
	method := jwt.GetSigningMethod(m.config.SigningKey.Algorithm)
	token := jwt.NewWithClaims(method, claims)
	token.Header["kid"] = m.config.SigningKey.ID
	token.Header["typ"] = "at+jwt"
	raw, err := token.SignedString(m.config.SigningKey.Key)
	if err != nil {
		return "", err
	}
	if len(raw) > m.config.MaxTokenBytes {
		return "", fmt.Errorf("JWT exceeds configured size")
	}
	return raw, nil
}

func (m *tokenManager) validate(raw string) (Principal, error) {
	if raw == "" || len(raw) > m.config.MaxTokenBytes {
		return Principal{}, ErrUnauthorized
	}
	claims := jwt.MapClaims{}
	token, err := jwt.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		kid, ok := t.Header["kid"].(string)
		key, exists := m.keys[kid]
		if !ok || !exists || t.Method.Alg() != key.Algorithm || t.Header["typ"] != "at+jwt" {
			return nil, ErrUnauthorized
		}
		return key.Key, nil
	}, jwt.WithValidMethods([]string{"HS256", "EdDSA"}), jwt.WithIssuer(m.config.Issuer),
		jwt.WithAudience(m.config.Audience), jwt.WithExpirationRequired(), jwt.WithIssuedAt(),
		jwt.WithLeeway(m.config.ClockTolerance), jwt.WithTimeFunc(m.clock), jwt.WithJSONNumber(), jwt.WithStrictDecoding())
	if err != nil || token == nil || !token.Valid || claims["token_use"] != "access" {
		return Principal{}, ErrUnauthorized
	}
	sub, _ := claims["sub"].(string)
	sid, _ := claims["sid"].(string)
	jti, _ := claims["jti"].(string)
	exp, e1 := claims.GetExpirationTime()
	iat, e2 := claims.GetIssuedAt()
	if sub == "" || sid == "" || jti == "" || exp == nil || iat == nil || e1 != nil || e2 != nil || !exp.After(iat.Time) {
		return Principal{}, ErrUnauthorized
	}
	return Principal{userID: sub, sessionID: sid, claims: claims, authority: m}, nil
}

func newSecret() (raw, digest string, err error) {
	b := make([]byte, 32)
	if _, err = rand.Read(b); err != nil {
		return
	}
	raw = base64.RawURLEncoding.EncodeToString(b)
	digest, _ = secretDigest(raw)
	return
}

func secretDigest(raw string) (string, bool) {
	if len(raw) != 43 || strings.ContainsAny(raw, "\n\r") {
		return "", false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil || len(b) != 32 {
		return "", false
	}
	hash := sha256.Sum256(b)
	return hex.EncodeToString(hash[:]), true
}

// cloneClaims keeps the verified token immutable to callers and policy hooks.
func cloneClaims(v map[string]any) map[string]any {
	b, _ := json.Marshal(v)
	var result map[string]any
	decoder := json.NewDecoder(strings.NewReader(string(b)))
	decoder.UseNumber()
	_ = decoder.Decode(&result)
	return result
}
