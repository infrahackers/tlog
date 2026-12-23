package memory

import "golang.org/x/sys/unix"

// Machine gives how much memory is available now, and how much there is: 0 for what can't be told. macOS has
// no figure for what's available that can be relied on, so there's only the total.
func Machine() (available, total int64) {
	size, err := unix.SysctlUint64("hw.memsize")
	if err != nil || size > 1<<62 {
		return 0, 0
	}
	return 0, int64(size)
}
