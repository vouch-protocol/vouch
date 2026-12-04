package signer

import "errors"

// ErrInvalidValidSeconds is the refusal for a lifetime below zero. A signed
// object with a negative lifetime is born expired, so nothing is signed.
//
// In Go an option struct's zero value means "not set", so ValidSeconds 0
// keeps its documented meaning (the default lifetime, or no end date where
// the builder says so). Every other value must be above zero.
var ErrInvalidValidSeconds = errors.New("valid_seconds must be a whole number of seconds greater than zero")

// CheckLifetime refuses a lifetime below zero. Zero means "not set".
func CheckLifetime(seconds int) error {
	if seconds < 0 {
		return ErrInvalidValidSeconds
	}
	return nil
}

// lifetimeOrDefault is seconds when set, def when seconds is zero, and an
// error when seconds is below zero.
func lifetimeOrDefault(seconds, def int) (int, error) {
	if err := CheckLifetime(seconds); err != nil {
		return 0, err
	}
	if seconds == 0 {
		return def, nil
	}
	return seconds, nil
}
