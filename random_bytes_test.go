package spring_password_encoder

import (
	"fmt"
	"testing"
)

func Test_GenerateRandomBytes(t *testing.T) {
	testCases := []struct {
		name        string
		n           uint32
		expectedErr bool
	}{
		{"Test Success with 32 bytes", 32, false},
		{"Test Success with 16 bytes", 16, false},
		{"Test Success with 1 byte", 1, false},
		{"Test Success with 0 bytes", 0, false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result, err := GenerateRandomBytes(tc.n)

			if (err != nil) != tc.expectedErr {
				t.Errorf("Expected %v, got %v instead", tc.expectedErr, err != nil)
			}

			if uint32(len(result)) != tc.n {
				t.Errorf("Expected %d, got %d instead", tc.n, len(result))
			}
		})
	}
}

func Test_GenerateRandomBytes_Error(t *testing.T) {
	oldRandRead := randRead
	defer func() {
		randRead = oldRandRead
	}()

	randRead = func(b []byte) (int, error) {
		return 0, fmt.Errorf("Error")
	}

	_, err := GenerateRandomBytes(16)
	if err == nil {
		t.Errorf("Expected error, got nil instead")
	}
}
