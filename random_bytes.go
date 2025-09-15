package spring_password_encoder

import "crypto/rand"

// randRead is a variable to allow for mocking the random byte generation in tests.
var randRead = rand.Read

// GenerateRandomBytes returns a byte slice of a specific length filled with cryptographically secure random bytes.
func GenerateRandomBytes(n uint32) ([]byte, error) {
	b := make([]byte, n)
	// Read attempts to fill the byte slice with random bytes.
	_, err := randRead(b)
	if err != nil {
		// Return an error if the random number generator fails.
		return nil, err
	}

	// Return the byte slice.
	return b, nil
}
