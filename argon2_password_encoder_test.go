package spring_password_encoder

import (
	"errors"
	"fmt"
	"testing"
)

const (
	PWD                           = "123456789ABCDEFGhijklmonpqrstuvwxyz!@#$%^&*()"
	HASH_PWD                      = "$argon2id$v=19$m=65536,t=1,p=4$OvsIzDnA9+j+ieL4chiHKQ$4N4Zt4NMpOFMaqjIOdGY6OiYuRBH219EkUsKFP/Hesg"
	INVALID_HASH_PWD              = "InvalidHash"
	INVALID_VERSION_SCAN_HASH_PWD = "$argon2id$1234$m=65536,t=1,p=4$OvsIzDnA9+j+ieL4chiHKQ$4N4Zt4NMpOFMaqjIOdGY6OiYuRBH219EkUsKFP/Hesg"
	INVALID_VERSION_HASH_PWD      = "$argon2id$v=1234$m=65536,t=1,p=4$OvsIzDnA9+j+ieL4chiHKQ$4N4Zt4NMpOFMaqjIOdGY6OiYuRBH219EkUsKFP/Hesg"
	INVALID_CONFIG_HASH_PWD       = "$argon2id$v=19$1234,1234,1234$OvsIzDnA9+j+ieL4chiHKQ$4N4Zt4NMpOFMaqjIOdGY6OiYuRBH219EkUsKFP/Hesg"
	INVALID_BASE64_SALT_HASH_PWD  = "$argon2id$v=19$m=65536,t=1,p=4$!!!$4N4Zt4NMpOFMaqjIOdGY6OiYuRBH219EkUsKFP/Hesg"
	INVALID_BASE64_HASH_HASH_PWD  = "$argon2id$v=19$m=65536,t=1,p=4$OvsIzDnA9+j+ieL4chiHKQ$!!!"
)

func Test_Encode(t *testing.T) {

	encoder := NewArgon2PasswordEncoder(SALT_LENGTH, ITERATIONS, MEMORY, PARALLELISM, KEY_LENGTH)

	testCases := []struct {
		name    string
		errFunc func(n uint32) ([]byte, error)
	}{
		{
			name:    "TestSuccess",
			errFunc: nil,
		},
		{
			name:    "TestRandomBytesFails",
			errFunc: func(n uint32) ([]byte, error) { return nil, fmt.Errorf("random bytes generation failed") },
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.errFunc != nil {
				oldFunc := generateRandomBytes

				generateRandomBytes = tc.errFunc

				_, err := encoder.Encode(PWD)

				generateRandomBytes = oldFunc

				if err == nil {
					t.Errorf("Expected nil, got %q", err)
				}

			} else {
				_, err := encoder.Encode(PWD)
				if err != nil {
					t.Errorf("Expected nil, got %q", err)
				}

			}

		})
	}

}

func Test_DecodeHash(t *testing.T) {

	testCases := []struct {
		name      string
		hashedPwd string
		err       error
	}{
		{
			name:      "TestSuccess",
			hashedPwd: HASH_PWD,
			err:       nil,
		},
		{
			name:      "TestErrInvalidHash",
			hashedPwd: INVALID_HASH_PWD,
			err:       ErrInvalidHash,
		},
		{
			name:      "TestVersionScanError",
			hashedPwd: INVALID_VERSION_SCAN_HASH_PWD,
			err:       ErrScan,
		},
		{
			name:      "TestErrIncompatibleVersion",
			hashedPwd: INVALID_VERSION_HASH_PWD,
			err:       ErrIncompatibleVersion,
		},
		{
			name:      "TestConfigScanError",
			hashedPwd: INVALID_CONFIG_HASH_PWD,
			err:       ErrScan,
		},
		{
			name:      "TestSaltBase64DecodeError",
			hashedPwd: INVALID_BASE64_SALT_HASH_PWD,
			err:       ErrBase64Decode,
		},
		{
			name:      "TestHashBase64DecodeError",
			hashedPwd: INVALID_BASE64_HASH_HASH_PWD,
			err:       ErrBase64Decode,
		},
	}

	for _, tc := range testCases {

		t.Run(tc.name, func(t *testing.T) {
			enc, _, _, err := decodeHash(tc.hashedPwd)

			if tc.err != nil {
				if err == nil || !errors.Is(err, tc.err) {
					t.Errorf("Expected %q, got %q", tc.err, err)
				}
				return
			}

			encoder := NewDefaultArgon2PasswordEncoder()

			if encoder.iterations != enc.iterations {
				t.Errorf("Expected %d, got %d", encoder.iterations, enc.iterations)
			}
			if encoder.memory != enc.memory {
				t.Errorf("Expected %d, got %d", encoder.memory, enc.memory)
			}
			if encoder.parallelism != enc.parallelism {
				t.Errorf("Expected %d, got %d", encoder.parallelism, enc.parallelism)
			}
			if encoder.keyLength != enc.keyLength {
				t.Errorf("Expected %d, got %d", encoder.keyLength, enc.keyLength)
			}
			if encoder.saltLength != enc.saltLength {
				t.Errorf("Expected %q, got %q", encoder.saltLength, enc.saltLength)
			}
		})
	}

}

func Test_Matches(t *testing.T) {
	testCases := []struct {
		name      string
		password  string
		hashedPwd string
		match     bool
		err       error
	}{
		{
			name:      "TestSuccess",
			password:  PWD,
			hashedPwd: HASH_PWD,
			match:     true,
			err:       nil,
		},
		{
			name:      "TestPasswordMismatch",
			password:  INVALID_HASH_PWD,
			hashedPwd: HASH_PWD,
			match:     false,
			err:       nil,
		},
		{
			name:      "TestDecodeHashError",
			password:  PWD,
			hashedPwd: INVALID_HASH_PWD,
			match:     false,
			err:       ErrInvalidHash,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			encoder := NewArgon2PasswordEncoder(SALT_LENGTH, ITERATIONS, MEMORY, PARALLELISM, KEY_LENGTH)

			match, err := encoder.Matches(tc.password, tc.hashedPwd)

			if tc.err != nil {
				if err == nil || !errors.Is(err, tc.err) {
					t.Errorf("Expected %q, got %q", tc.err, err)
				}
				return
			}

			if err != nil {
				t.Errorf("Expected nil, got %q", err)
			}

			if match != tc.match {
				t.Errorf("Expected %v, got %v", tc.match, match)
			}
		})
	}
}
