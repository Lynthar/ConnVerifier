package ndt7

import (
	"encoding/json"
	"strconv"
)

// Int53 is an optional nonnegative integer in JSON's exact interoperable range.
type Int53 struct {
	Value int64
	Valid bool
}

// UnmarshalJSON leaves a missing or invalid measurement indistinguishable from an unavailable counter.
func (v *Int53) UnmarshalJSON(b []byte) error {
	n, err := strconv.ParseInt(string(b), 10, 64)
	*v = Int53{}
	if err == nil && n >= 0 && n < 1<<53 {
		*v = Int53{Value: n, Valid: true}
	}
	return nil
}

// AppInfo reports payload bytes and elapsed microseconds at the server.
type AppInfo struct {
	ElapsedTime, NumBytes Int53
}

// ConnectionInfo retains only the test identifier from the server's connection record.
type ConnectionInfo struct {
	UUID *string
}

// TCPInfo holds the ndt7 TCP counters. All times are in microseconds.
type TCPInfo struct {
	BusyTime, BytesAcked, BytesReceived, BytesSent, BytesRetrans Int53
	ElapsedTime, MinRTT, RTT, RTTVar, RWndLimited, SndBufLimited Int53
}

// Measurement contains the optional fields of one server text message.
type Measurement struct {
	AppInfo        *AppInfo
	ConnectionInfo *ConnectionInfo
	Origin, Test   *string
	TCPInfo        *TCPInfo
}

func decodeMeasurement(data []byte) *Measurement {
	var m *Measurement
	if err := json.Unmarshal(data, &m); err != nil {
		return nil
	}
	return m
}
