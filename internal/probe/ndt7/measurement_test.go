package ndt7

import (
	"bytes"
	"encoding/json"
	"testing"
)

const specSample = `{
	"AppInfo":{"ElapsedTime":1234,"NumBytes":1234},
	"ConnectionInfo":{"Client":"192.0.2.1:5678","Server":"192.0.2.2:2345",
		"UUID":"test-id","StartTime":"2019-07-16T15:26:05Z"},
	"Origin":"server","Test":"download",
	"TCPInfo":{"BusyTime":1234,"BytesAcked":1234,"BytesReceived":1234,"BytesSent":1234,
		"BytesRetrans":1234,"ElapsedTime":1234,"MinRTT":1234,"RTT":1234,"RTTVar":1234,
		"RWndLimited":1234,"SndBufLimited":1234}
}`

const kernelSample = `{
	"ConnectionInfo":{"Client":"192.0.2.1:40000","Server":"192.0.2.2:443","UUID":"test-upload"},
	"AppInfo":{"ElapsedTime":9800000,"NumBytes":12345678},
	"TCPInfo":{"ElapsedTime":9800010,"State":1,"CaState":0,"Retransmits":0,"SndMSS":1448,
		"RcvMSS":1448,"Unacked":2,"Sacked":0,"Lost":0,"PMTU":1500,"RTT":15200,"RTTVar":920,
		"SndCwnd":42,"BytesAcked":12345680,"BytesReceived":12345678,"DeliveryRate":12000000},
	"BBRInfo":{"BW":12000000,"MinRTT":13000}
}`

func TestDecodeMeasurement(t *testing.T) {
	m := decodeMeasurement([]byte(specSample))
	if m == nil || m.ConnectionInfo == nil || m.ConnectionInfo.UUID == nil || *m.ConnectionInfo.UUID != "test-id" ||
		m.Origin == nil || *m.Origin != "server" || m.Test == nil || *m.Test != "download" || m.AppInfo == nil || m.TCPInfo == nil {
		t.Fatalf("incomplete measurement: %+v", m)
	}
	for _, n := range numbers(m) {
		if n != (Int53{1234, true}) {
			t.Errorf("counter = %+v", n)
		}
	}
	b, err := json.Marshal(m)
	if err != nil || bytes.Contains(b, []byte("192.0.2.")) || bytes.Contains(b, []byte("StartTime")) {
		t.Fatalf("stored connection fields: %s, %v", b, err)
	}
	m = decodeMeasurement([]byte(`{"AppInfo":{"NumBytes":0},"TCPInfo":{
		"BytesReceived":9007199254740991,"RTT":-1,"BytesAcked":9007199254740992,
		"BytesSent":18446744073709551616,"BusyTime":null,"MinRTT":1.5,"RTTVar":"123"}}`))
	if m == nil || m.AppInfo == nil || m.TCPInfo == nil || m.AppInfo.NumBytes != (Int53{0, true}) ||
		m.TCPInfo.BytesReceived != (Int53{1<<53 - 1, true}) || m.ConnectionInfo != nil || m.Test != nil {
		t.Fatalf("boundary or optional field lost: %+v", m)
	}
	for _, n := range []Int53{m.AppInfo.ElapsedTime, m.TCPInfo.RTT, m.TCPInfo.BytesAcked,
		m.TCPInfo.BytesSent, m.TCPInfo.BusyTime, m.TCPInfo.MinRTT, m.TCPInfo.RTTVar} {
		if n.Valid {
			t.Errorf("unexpected valid counter: %d", n.Value)
		}
	}
	b, _ = json.Marshal(decodeMeasurement([]byte(kernelSample)))
	for _, field := range []string{"192.0.2.", "BBRInfo", "SndCwnd", "DeliveryRate"} {
		if bytes.Contains(b, []byte(field)) {
			t.Errorf("retained %s in %s", field, b)
		}
	}
}

func numbers(m *Measurement) []Int53 {
	var values []Int53
	if a := m.AppInfo; a != nil {
		values = append(values, a.ElapsedTime, a.NumBytes)
	}
	if s := m.TCPInfo; s != nil {
		values = append(values, s.BusyTime, s.BytesAcked, s.BytesReceived, s.BytesSent, s.BytesRetrans,
			s.ElapsedTime, s.MinRTT, s.RTT, s.RTTVar, s.RWndLimited, s.SndBufLimited)
	}
	return values
}

func FuzzDecodeMeasurement(f *testing.F) {
	for _, s := range []string{specSample, kernelSample, "{}", "null", `{"TCPInfo":{"RTT":9007199254740993}}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		m := decodeMeasurement(b)
		if m == nil {
			return
		}
		if !json.Valid(b) {
			t.Fatal("accepted malformed JSON")
		}
		for _, n := range numbers(m) {
			if n.Value < 0 || n.Value >= 1<<53 || !n.Valid && n.Value != 0 {
				t.Fatalf("invalid counter: %+v", n)
			}
		}
	})
}
