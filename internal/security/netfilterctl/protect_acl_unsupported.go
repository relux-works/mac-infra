//go:build !darwin || !cgo

package netfilterctl

import "errors"

func requireSafeACL(int) error {
	return errors.New("extended ACL verification requires darwin with cgo")
}
