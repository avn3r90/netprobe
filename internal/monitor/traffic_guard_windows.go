//go:build windows

package monitor

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

func getSystemNetworkBytes() (uint64, error) {
	var table *windows.MibIfTable2
	err := windows.GetIfTable2Ex(windows.MibIfTableNormal, &table)
	if err != nil {
		return 0, err
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))

	var totalBytes uint64
	num := int(table.NumEntries)
	if num == 0 {
		return 0, nil
	}

	rows := unsafe.Slice(&table.Table[0], num)
	for i := 0; i < num; i++ {
		row := rows[i]
		// Skip loopback (Type 24 = IF_TYPE_SOFTWARE_LOOPBACK)
		if row.Type == 24 {
			continue
		}
		// Only consider Up interfaces (OperStatus 1 = IfOperStatusUp)
		if row.OperStatus == 1 {
			totalBytes += row.InOctets + row.OutOctets
		}
	}
	return totalBytes, nil
}
