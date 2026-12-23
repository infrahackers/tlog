//go:build !linux && !darwin

package memory

// Machine gives how much memory is available now, and how much there is: 0 for what can't be told, as here.
func Machine() (available, total int64) { return 0, 0 }
