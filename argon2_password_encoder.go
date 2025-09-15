package spring_password_encoder

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

var (
	// ErrInvalidHash is returned when the encoded hash is not in the correct format.
	ErrInvalidHash = errors.New("the encoded hash is not in the correct format")
	// ErrIncompatibleVersion is returned when the Argon2 version in the hash is not supported.
	ErrIncompatibleVersion = errors.New("incompatible version of argon2")
	// ErrScan is returned when there is an error scanning hash parameters.
	ErrScan = errors.New("error scanning hash parameters")
	// ErrBase64Decode is returned when there is a Base64 decoding error.
	ErrBase64Decode = errors.New("error decoding base64 string")
)

var (
	// generateRandomBytes is a variable to allow for mocking the random byte generation in tests.
	generateRandomBytes = GenerateRandomBytes
)

// Argon2PasswordEncoder is compatible with Spring's Argon2 password encoder.
type Argon2PasswordEncoder struct {
	memory      uint32
	iterations  uint32
	parallelism uint8
	saltLength  uint32
	keyLength   uint32
}

// NewArgon2PasswordEncoder creates a new Argon2 password encoder with configurable parameters.
func NewArgon2PasswordEncoder(saltLength, iterations, memory uint32, parallelism uint8, keyLength uint32) *Argon2PasswordEncoder {
	return &Argon2PasswordEncoder{
		saltLength:  saltLength,
		iterations:  iterations,
		memory:      memory,
		parallelism: parallelism,
		keyLength:   keyLength,
	}

}

const (
	SALT_LENGTH = 16
	ITERATIONS  = 1
	MEMORY      = 64 * 1024
	PARALLELISM = 4
	KEY_LENGTH  = 32
)

// NewDefaultArgon2PasswordEncoder creates a new Argon2 password encoder with default parameters.
func NewDefaultArgon2PasswordEncoder() *Argon2PasswordEncoder {
	return NewArgon2PasswordEncoder(SALT_LENGTH, ITERATIONS, MEMORY, PARALLELISM, KEY_LENGTH)
}

// Encode encrypts and encodes a plain text password according to the Argon2id standard.
func (e *Argon2PasswordEncoder) Encode(plainPassword string) (string, error) {
	salt, err := generateRandomBytes(e.saltLength)
	if err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(plainPassword), salt, e.iterations, e.memory, e.parallelism, e.keyLength)

	b64Hash := base64.RawStdEncoding.EncodeToString(hash)
	b64Salt := base64.RawStdEncoding.EncodeToString(salt)

	encodedHash := fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, e.memory, e.iterations, e.parallelism, b64Salt, b64Hash)

	return encodedHash, nil

}

// Matches tests if a plain text password matches a previously encoded password.
// This is used to check if a provided password is valid.
func (e *Argon2PasswordEncoder) Matches(plainPassword string, encodedPasswordHash string) (bool, error) {
	p, salt, hash, err := decodeHash(encodedPasswordHash)
	if err != nil {
		return false, err
	}

	// Derive the key from the plain password using the same parameters from the encoded hash.
	otherHash := argon2.IDKey([]byte(plainPassword), salt, p.iterations, p.memory, p.parallelism, p.keyLength)

	// Check that the contents of the hashed passwords are identical. Use a constant-time comparison
	// to help prevent timing attacks.
	if subtle.ConstantTimeCompare(hash, otherHash) == 1 {
		return true, nil
	}
	return false, nil
}

// decodeHash parses the encoded hash string to extract the Argon2 parameters, salt, and hash.
func decodeHash(encodedHash string) (p *Argon2PasswordEncoder, salt, hash []byte, err error) {
	vals := strings.Split(encodedHash, "$")
	if len(vals) != 6 {
		return nil, nil, nil, ErrInvalidHash
	}

	var version int
	_, err = fmt.Sscanf(vals[2], "v=%d", &version)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %w", ErrScan, err)
	}
	if version != argon2.Version {
		return nil, nil, nil, ErrIncompatibleVersion
	}

	p = &Argon2PasswordEncoder{}
	_, err = fmt.Sscanf(vals[3], "m=%d,t=%d,p=%d", &p.memory, &p.iterations, &p.parallelism)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %w", ErrScan, err)
	}

	salt, err = base64.RawStdEncoding.Strict().DecodeString(vals[4])
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %w", ErrBase64Decode, err)
	}
	p.saltLength = uint32(len(salt))

	hash, err = base64.RawStdEncoding.Strict().DecodeString(vals[5])
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %w", ErrBase64Decode, err)
	}
	p.keyLength = uint32(len(hash))

	return p, salt, hash, nil
}
