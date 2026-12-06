package netenv

// UDPDrops is how many UDP datagrams this host has dropped because a socket's
// receive buffer was full, counted since it started, over every socket; false
// where that cannot be read. It tells a receiver that fell behind from loss on the
// path, by its growth over a test. On macOS it sees only part of what an
// overloaded host drops, and it wraps at 2^32.
func UDPDrops() (uint64, bool) { return udpDrops() }
