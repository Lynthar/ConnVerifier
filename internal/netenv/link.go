package netenv

// LinkCounts is what an interface has received and sent since it came up, in
// bytes with their link-layer headers.
type LinkCounts struct{ Received, Sent uint64 }

// Link reads the counters of the interface named name; ok is false where the
// platform or the interface does not tell.
func Link(name string) (LinkCounts, bool) { return link(name) }
