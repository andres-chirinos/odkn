package providers

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	// MaxBitstringDecompressedBytes caps GZIP decompression to 16 MiB to block GZIP bombs.
	MaxBitstringDecompressedBytes int64 = 16 << 20
)

var (
	ErrBitstringTooLarge = errors.New("bitstring status list exceeds 16 MiB decompression cap")
	ErrBitstringExpired  = errors.New("bitstring status list validUntil expired")
	ErrInvalidStatusSize = errors.New("unsupported bitstring statusSize (must be 1, 2, 4, or 8)")
)

// BitstringStatusListCredential represents a W3C Bitstring Status List v1.0 credential.
type BitstringStatusListCredential struct {
	ID                string `json:"id"`
	ValidFrom         string `json:"validFrom,omitempty"`
	ValidUntil        string `json:"validUntil,omitempty"`
	CredentialSubject struct {
		ID            string `json:"id"`
		Type          string `json:"type"`
		StatusPurpose string `json:"statusPurpose"` // revocation | suspension
		EncodedList   string `json:"encodedList"`   // multibase 'u' + base64url(gzip(bitstring))
		StatusSize    int    `json:"statusSize,omitempty"`
	} `json:"credentialSubject"`
}

// CheckBitstringStatus performs O(1) offline lookup on a W3C Bitstring Status List v1.0.
// Returns (statusValue, validUntil, error). For statusSize=1, statusValue != 0 means revoked/suspended.
func CheckBitstringStatus(rawJSON []byte, index uint64, now time.Time) (uint8, time.Time, error) {
	var cred BitstringStatusListCredential
	if err := json.Unmarshal(rawJSON, &cred); err != nil {
		return 0, time.Time{}, fmt.Errorf("parse bitstring credential: %w", err)
	}

	var validUntil time.Time
	if cred.ValidUntil != "" {
		t, err := time.Parse(time.RFC3339, cred.ValidUntil)
		if err != nil {
			return 0, time.Time{}, fmt.Errorf("invalid bitstring validUntil: %w", err)
		}
		validUntil = t.UTC()
		if !now.Before(validUntil) {
			return 0, validUntil, fmt.Errorf("%w: expired at %s", ErrBitstringExpired, cred.ValidUntil)
		}
	}

	statusSize := cred.CredentialSubject.StatusSize
	if statusSize == 0 {
		statusSize = 1
	}
	if statusSize != 1 && statusSize != 2 && statusSize != 4 && statusSize != 8 {
		return 0, validUntil, fmt.Errorf("%w: got %d", ErrInvalidStatusSize, statusSize)
	}

	encoded := cred.CredentialSubject.EncodedList
	if len(encoded) > 0 && encoded[0] == 'u' {
		encoded = encoded[1:] // Strip W3C multibase base64url prefix 'u'
	}
	compressed, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		compressed, err = base64.URLEncoding.DecodeString(encoded)
		if err != nil {
			return 0, validUntil, fmt.Errorf("decode base64url encodedList: %w", err)
		}
	}

	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return 0, validUntil, fmt.Errorf("open gzip bitstring: %w", err)
	}
	defer gz.Close()

	limited := io.LimitReader(gz, MaxBitstringDecompressedBytes+1)
	rawBits, err := io.ReadAll(limited)
	if err != nil {
		return 0, validUntil, fmt.Errorf("decompress bitstring: %w", err)
	}
	if int64(len(rawBits)) > MaxBitstringDecompressedBytes {
		return 0, validUntil, ErrBitstringTooLarge
	}

	bitOffset := index * uint64(statusSize)
	byteIndex := bitOffset / 8
	if byteIndex >= uint64(len(rawBits)) {
		return 0, validUntil, fmt.Errorf("bitstring index %d out of bounds", index)
	}
	shift := 8 - uint64(statusSize) - (bitOffset % 8)
	mask := uint8((1 << statusSize) - 1)
	val := (rawBits[byteIndex] >> shift) & mask
	return val, validUntil, nil
}
