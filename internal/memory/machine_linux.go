package memory

// Machine gives how much memory is available now, and how much there is: 0 for what can't be told.
func Machine() (available, total int64) { return linux("/") }
