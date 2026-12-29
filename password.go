package vigilia

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Argon2id encodes its parameters and salt with each hash. Parameters are
// checked before allocation, including when verifying stored hashes.
type Argon2id struct {
	Memory      uint32 // KiB
	Iterations  uint32
	Parallelism uint8
}

func DefaultArgon2id() Argon2id {
	return Argon2id{Memory: 19 * 1024, Iterations: 2, Parallelism: 1}
}

func (a Argon2id) valid() bool {
	return a.Memory >= 8*uint32(a.Parallelism) && a.Memory <= 256*1024 &&
		a.Iterations >= 1 && a.Iterations <= 10 && a.Parallelism >= 1 && a.Parallelism <= 16
}

func (a Argon2id) Hash(password string) (string, error) {
	if !a.valid() {
		return "", fmt.Errorf("invalid Argon2id parameters")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, a.Iterations, a.Memory, a.Parallelism, 32)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", a.Memory, a.Iterations, a.Parallelism,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(hash)), nil
}

func (a Argon2id) Verify(password, encoded string) (bool, bool, error) {
	if !a.valid() || len(encoded) > 512 {
		return false, false, fmt.Errorf("invalid Argon2id hash or parameters")
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false, false, fmt.Errorf("invalid Argon2id hash")
	}
	var stored Argon2id
	n, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &stored.Memory, &stored.Iterations, &stored.Parallelism)
	if err != nil || n != 3 || !stored.valid() || parts[3] != fmt.Sprintf("m=%d,t=%d,p=%d", stored.Memory, stored.Iterations, stored.Parallelism) {
		return false, false, fmt.Errorf("invalid Argon2id parameters")
	}
	salt, err := base64.RawStdEncoding.Strict().DecodeString(parts[4])
	if err != nil || len(salt) < 16 || len(salt) > 64 {
		return false, false, fmt.Errorf("invalid Argon2id salt")
	}
	expected, err := base64.RawStdEncoding.Strict().DecodeString(parts[5])
	if err != nil || len(expected) != 32 {
		return false, false, fmt.Errorf("invalid Argon2id digest")
	}
	actual := argon2.IDKey([]byte(password), salt, stored.Iterations, stored.Memory, stored.Parallelism, 32)
	valid := subtle.ConstantTimeCompare(actual, expected) == 1
	stronger := a.Memory >= stored.Memory && a.Iterations >= stored.Iterations && (a.Memory > stored.Memory || a.Iterations > stored.Iterations || a.Parallelism > stored.Parallelism)
	return valid, valid && stronger, nil
}
