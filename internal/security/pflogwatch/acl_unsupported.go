//go:build !darwin || !cgo

package pflogwatch

func requireSafeACL(fd int) error {
	return NewError(CodeUnsafePermissions, "Darwin cgo ACL inspection is required", nil)
}
