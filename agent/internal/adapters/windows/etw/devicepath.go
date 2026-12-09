package etw

import (
	"sort"
	"strings"
)

// DeviceMap traduce rutas NT (\Device\HarddiskVolume3\x) a rutas DOS
// (C:\x) y al revés. ETW informa rutas NT; la política y el usuario hablan
// en rutas DOS.
type DeviceMap struct {
	// entradas ordenadas por largo de dispositivo (más largo primero).
	byDevice []devEntry
	byDrive  map[string]string // "c:" -> "\device\harddiskvolume3"
}

type devEntry struct {
	devLower string
	drive    string // "C:"
}

// NewDeviceMap arma el mapa desde pares letra -> dispositivo, por ejemplo
// {"C:": `\Device\HarddiskVolume3`}.
func NewDeviceMap(drives map[string]string) *DeviceMap {
	d := &DeviceMap{byDrive: map[string]string{}}
	for drive, dev := range drives {
		drive = strings.ToUpper(strings.TrimSuffix(drive, `\`))
		dev = strings.TrimSuffix(dev, `\`)
		if drive == "" || dev == "" {
			continue
		}
		d.byDevice = append(d.byDevice, devEntry{devLower: strings.ToLower(dev), drive: drive})
		d.byDrive[strings.ToLower(drive)] = dev
	}
	sort.Slice(d.byDevice, func(i, j int) bool {
		if len(d.byDevice[i].devLower) != len(d.byDevice[j].devLower) {
			return len(d.byDevice[i].devLower) > len(d.byDevice[j].devLower)
		}
		return d.byDevice[i].drive < d.byDevice[j].drive
	})
	return d
}

// ToDOS convierte una ruta NT a DOS. Si no la conoce la devuelve igual.
func (d *DeviceMap) ToDOS(nt string) string {
	if nt == "" {
		return nt
	}
	low := strings.ToLower(nt)
	switch {
	case strings.HasPrefix(low, `\??\`):
		return nt[4:]
	case strings.HasPrefix(low, `\device\mup\`):
		return `\\` + nt[len(`\device\mup\`):]
	}
	if d == nil {
		return nt
	}
	for _, e := range d.byDevice {
		if strings.HasPrefix(low, e.devLower) {
			rest := nt[len(e.devLower):]
			if rest == "" || rest[0] == '\\' {
				if rest == "" {
					rest = `\`
				}
				return e.drive + rest
			}
		}
	}
	return nt
}

// ToNT convierte una ruta DOS a NT. Si no la conoce la devuelve igual.
func (d *DeviceMap) ToNT(dos string) string {
	if len(dos) >= 2 && dos[1] == ':' && d != nil {
		if dev, ok := d.byDrive[strings.ToLower(dos[:2])]; ok {
			return dev + dos[2:]
		}
	}
	if strings.HasPrefix(dos, `\\`) && !strings.HasPrefix(dos, `\\?\`) && !strings.HasPrefix(dos, `\\.\`) {
		return `\Device\Mup\` + dos[2:]
	}
	return dos
}
