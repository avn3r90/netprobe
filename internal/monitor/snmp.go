package monitor

import (
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// SNMPStatus holds lightweight MIB-II interface error & uptime counters from the local router.
type SNMPStatus struct {
	Timestamp     time.Time `json:"timestamp"`
	Host          string    `json:"host"`
	InterfaceIdx  int       `json:"interface_idx"`
	SysUpTimeSec  uint64    `json:"sys_uptime_sec"`
	IfOperStatus  int       `json:"if_oper_status"` // 1=up, 2=down
	IfInErrors    uint64    `json:"if_in_errors"`
	IfOutErrors   uint64    `json:"if_out_errors"`
	IfInDiscards  uint64    `json:"if_in_discards"`
	Reachable     bool      `json:"reachable"`
	Error         string    `json:"error,omitempty"`
}

// PollSNMPv2c performs a pure-Go, zero-dependency SNMPv2c GetRequest for MIB-II interface error counters.
func PollSNMPv2c(host, community string, ifIdx int, timeout time.Duration) SNMPStatus {
	if ifIdx <= 0 {
		ifIdx = 1
	}
	if community == "" {
		community = "public"
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	addr := host
	if _, _, err := net.SplitHostPort(host); err != nil {
		addr = net.JoinHostPort(host, "161")
	}

	st := SNMPStatus{
		Timestamp:    time.Now(),
		Host:         addr,
		InterfaceIdx: ifIdx,
	}

	oids := [][]int{
		{1, 3, 6, 1, 2, 1, 1, 3, 0},             // sysUpTime.0 (TimeTicks / 100 = sec)
		{1, 3, 6, 1, 2, 1, 2, 2, 1, 8, ifIdx},  // ifOperStatus
		{1, 3, 6, 1, 2, 1, 2, 2, 1, 14, ifIdx}, // ifInErrors
		{1, 3, 6, 1, 2, 1, 2, 2, 1, 20, ifIdx}, // ifOutErrors
		{1, 3, 6, 1, 2, 1, 2, 2, 1, 13, ifIdx}, // ifInDiscards
	}

	pkt := encodeSNMPv2cGetRequest(community, 1001, oids)

	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		st.Error = err.Error()
		return st
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err := conn.Write(pkt); err != nil {
		st.Error = err.Error()
		return st
	}

	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		st.Error = err.Error()
		return st
	}

	vals, err := decodeSNMPv2cResponse(buf[:n])
	if err != nil {
		st.Error = err.Error()
		return st
	}

	st.Reachable = true
	if v, ok := vals["1.3.6.1.2.1.1.3.0"]; ok {
		st.SysUpTimeSec = v / 100
	}
	if v, ok := vals[fmt.Sprintf("1.3.6.1.2.1.2.2.1.8.%d", ifIdx)]; ok {
		st.IfOperStatus = int(v)
	}
	if v, ok := vals[fmt.Sprintf("1.3.6.1.2.1.2.2.1.14.%d", ifIdx)]; ok {
		st.IfInErrors = v
	}
	if v, ok := vals[fmt.Sprintf("1.3.6.1.2.1.2.2.1.20.%d", ifIdx)]; ok {
		st.IfOutErrors = v
	}
	if v, ok := vals[fmt.Sprintf("1.3.6.1.2.1.2.2.1.13.%d", ifIdx)]; ok {
		st.IfInDiscards = v
	}

	return st
}

// --- Minimal ASN.1 BER Encoder/Decoder for SNMPv2c ---

func encodeTLV(tag byte, content []byte) []byte {
	l := len(content)
	var lenBytes []byte
	if l < 128 {
		lenBytes = []byte{byte(l)}
	} else {
		var tmp [4]byte
		binary.BigEndian.PutUint32(tmp[:], uint32(l))
		idx := 0
		for idx < 3 && tmp[idx] == 0 {
			idx++
		}
		numBytes := 4 - idx
		lenBytes = append([]byte{0x80 | byte(numBytes)}, tmp[idx:]...)
	}
	out := make([]byte, 0, 1+len(lenBytes)+l)
	out = append(out, tag)
	out = append(out, lenBytes...)
	out = append(out, content...)
	return out
}

func encodeBERInt(val int) []byte {
	if val == 0 {
		return encodeTLV(0x02, []byte{0})
	}
	var buf []byte
	v := uint32(val)
	for v > 0 {
		buf = append([]byte{byte(v & 0xff)}, buf...)
		v >>= 8
	}
	if buf[0]&0x80 != 0 {
		buf = append([]byte{0x00}, buf...)
	}
	return encodeTLV(0x02, buf)
}

func encodeBEROID(oid []int) []byte {
	if len(oid) < 2 {
		return encodeTLV(0x06, nil)
	}
	var body []byte
	body = append(body, byte(oid[0]*40+oid[1]))
	for _, sub := range oid[2:] {
		if sub < 128 {
			body = append(body, byte(sub))
		} else {
			var parts []byte
			v := sub
			parts = append(parts, byte(v&0x7f))
			v >>= 7
			for v > 0 {
				parts = append([]byte{byte((v & 0x7f) | 0x80)}, parts...)
				v >>= 7
			}
			body = append(body, parts...)
		}
	}
	return encodeTLV(0x06, body)
}

func encodeSNMPv2cGetRequest(community string, reqID int, oids [][]int) []byte {
	var varBinds []byte
	for _, oid := range oids {
		vb := append(encodeBEROID(oid), encodeTLV(0x05, nil)...) // OID + NULL
		varBinds = append(varBinds, encodeTLV(0x30, vb)...)
	}
	varBindList := encodeTLV(0x30, varBinds)

	pduContent := append(encodeBERInt(reqID), encodeBERInt(0)...)
	pduContent = append(pduContent, encodeBERInt(0)...)
	pduContent = append(pduContent, varBindList...)
	pdu := encodeTLV(0xA0, pduContent) // GetRequest-PDU

	msgContent := append(encodeBERInt(1), encodeTLV(0x04, []byte(community))...) // version=1 (v2c)
	msgContent = append(msgContent, pdu...)
	return encodeTLV(0x30, msgContent)
}

func readBERTLV(data []byte) (tag byte, content []byte, rest []byte, err error) {
	if len(data) < 2 {
		return 0, nil, nil, fmt.Errorf("truncated TLV")
	}
	tag = data[0]
	lByte := data[1]
	offset := 2
	var length int
	if lByte < 128 {
		length = int(lByte)
	} else {
		numBytes := int(lByte & 0x7f)
		if numBytes == 0 || numBytes > 4 || len(data) < 2+numBytes {
			return 0, nil, nil, fmt.Errorf("invalid BER length")
		}
		for i := 0; i < numBytes; i++ {
			length = (length << 8) | int(data[2+i])
		}
		offset += numBytes
	}
	if len(data) < offset+length {
		return 0, nil, nil, fmt.Errorf("truncated BER content")
	}
	return tag, data[offset : offset+length], data[offset+length:], nil
}

func decodeBEROID(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	parts := []string{
		strconv.Itoa(int(b[0]) / 40),
		strconv.Itoa(int(b[0]) % 40),
	}
	val := 0
	for i := 1; i < len(b); i++ {
		val = (val << 7) | int(b[i]&0x7f)
		if b[i]&0x80 == 0 {
			parts = append(parts, strconv.Itoa(val))
			val = 0
		}
	}
	return strings.Join(parts, ".")
}

func decodeBERUint(b []byte) uint64 {
	var v uint64
	for _, bt := range b {
		v = (v << 8) | uint64(bt)
	}
	return v
}

func decodeSNMPv2cResponse(data []byte) (map[string]uint64, error) {
	tag, msgBody, _, err := readBERTLV(data)
	if err != nil || tag != 0x30 {
		return nil, fmt.Errorf("invalid SNMP sequence")
	}
	// version
	_, _, rest, err := readBERTLV(msgBody)
	if err != nil {
		return nil, err
	}
	// community
	_, _, rest, err = readBERTLV(rest)
	if err != nil {
		return nil, err
	}
	// GetResponse-PDU (0xA2)
	pduTag, pduBody, _, err := readBERTLV(rest)
	if err != nil || pduTag != 0xA2 {
		return nil, fmt.Errorf("expected GetResponse-PDU")
	}
	// reqID, errStatus, errIndex
	_, _, pduRest, err := readBERTLV(pduBody)
	if err != nil {
		return nil, err
	}
	_, errStatusBytes, pduRest, err := readBERTLV(pduRest)
	if err != nil {
		return nil, err
	}
	if decodeBERUint(errStatusBytes) != 0 {
		return nil, fmt.Errorf("SNMP error status=%d", decodeBERUint(errStatusBytes))
	}
	_, _, pduRest, err = readBERTLV(pduRest)
	if err != nil {
		return nil, err
	}

	vbTag, vbListBody, _, err := readBERTLV(pduRest)
	if err != nil || vbTag != 0x30 {
		return nil, fmt.Errorf("expected VarBindList")
	}

	result := make(map[string]uint64)
	for len(vbListBody) > 0 {
		var vbBody []byte
		tag, vbBody, vbListBody, err = readBERTLV(vbListBody)
		if err != nil || tag != 0x30 {
			break
		}
		oidTag, oidBytes, valRest, err := readBERTLV(vbBody)
		if err != nil || oidTag != 0x06 {
			continue
		}
		valTag, valBytes, _, err := readBERTLV(valRest)
		if err != nil {
			continue
		}
		oidStr := decodeBEROID(oidBytes)
		// Integer (0x02), Counter32 (0x41), Gauge32 (0x42), TimeTicks (0x43), Counter64 (0x46)
		if valTag == 0x02 || valTag == 0x41 || valTag == 0x42 || valTag == 0x43 || valTag == 0x46 {
			result[oidStr] = decodeBERUint(valBytes)
		}
	}
	return result, nil
}
