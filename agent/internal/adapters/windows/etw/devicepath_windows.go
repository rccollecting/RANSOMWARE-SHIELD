//go:build windows

package etw

import (
	"golang.org/x/sys/windows"
)

// LoadDeviceMap arma el DeviceMap con QueryDosDevice para cada letra.
func LoadDeviceMap() *DeviceMap {
	drives := map[string]string{}
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return NewDeviceMap(drives)
	}
	buf := make([]uint16, 1024)
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		letter := string(rune('A'+i)) + ":"
		lp, _ := windows.UTF16PtrFromString(letter)
		n, err := windows.QueryDosDevice(lp, &buf[0], uint32(len(buf)))
		if err != nil || n == 0 {
			continue
		}
		drives[letter] = windows.UTF16ToString(buf[:n])
	}
	return NewDeviceMap(drives)
}
