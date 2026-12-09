package canary

import (
	"encoding/json"
	"strings"
	"unicode/utf16"
)

// Proveedores de sincronización.
const (
	ProviderOneDrive    = "onedrive"
	ProviderDropbox     = "dropbox"
	ProviderGoogleDrive = "google_drive"
	ProviderCloudFiles  = "cloud_files" // raíz registrada en la Cloud Files API (cualquier proveedor)
)

// SyncRoot es una carpeta sincronizada con la nube.
type SyncRoot struct {
	Path     string
	Provider string
	Source   string // de dónde salió: syncrootmanager, onedrive_account, dropbox_info, ...
}

// SyncSet es el conjunto de raíces conocidas.
type SyncSet []SyncRoot

// Covering devuelve la raíz que contiene a path (o es path).
func (s SyncSet) Covering(path string) (SyncRoot, bool) {
	p := normDir(path)
	for _, r := range s {
		rp := normDir(r.Path)
		if rp == "" {
			continue
		}
		if p == rp || strings.HasPrefix(p, rp+`\`) {
			return r, true
		}
	}
	return SyncRoot{}, false
}

func normDir(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), "/", `\`)
	p = strings.TrimRight(p, `\`)
	if strings.HasPrefix(p, `\\?\`) && !strings.HasPrefix(strings.ToLower(p), `\\?\unc\`) {
		p = p[4:]
	}
	return strings.ToLower(p)
}

// ProviderFromSyncRootID deduce el proveedor del nombre de la clave de
// SyncRootManager ("OneDrive!S-1-5-21-...!Personal|...", "GoogleDriveFS!...",
// "Dropbox!..."). Si no lo reconoce, es una raíz Cloud Files genérica.
func ProviderFromSyncRootID(id string) string {
	l := strings.ToLower(id)
	switch {
	case strings.HasPrefix(l, "onedrive"), strings.Contains(l, "sharepoint"):
		return ProviderOneDrive
	case strings.HasPrefix(l, "dropbox"):
		return ProviderDropbox
	case strings.Contains(l, "googledrive"), strings.Contains(l, "drivefs"):
		return ProviderGoogleDrive
	}
	return ProviderCloudFiles
}

// ParseDropboxInfo extrae las carpetas de info.json de Dropbox
// ({"personal": {"path": ...}, "business": {"path": ...}}).
func ParseDropboxInfo(b []byte) []string {
	var m map[string]struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil
	}
	var out []string
	for _, v := range m {
		if v.Path != "" {
			out = append(out, v.Path)
		}
	}
	return out
}

// Atributos de archivo de placeholders de la Cloud Files API.
const (
	attrRecallOnOpen       = 0x00040000
	attrPinned             = 0x00080000
	attrUnpinned           = 0x00100000
	attrRecallOnDataAccess = 0x00400000
	attrReparsePoint       = 0x00000400
	reparseTagCloudMask    = 0xFFFF0FFF
	reparseTagCloud        = 0x9000001A // IO_REPARSE_TAG_CLOUD y sus variantes _1.._F
)

// IsCloudPlaceholder informa si los atributos o el reparse tag son de un
// archivo o carpeta administrado por un proveedor de sincronización.
func IsCloudPlaceholder(attrs, reparseTag uint32) bool {
	if attrs&(attrRecallOnOpen|attrRecallOnDataAccess|attrPinned|attrUnpinned) != 0 {
		return true
	}
	return attrs&attrReparsePoint != 0 && reparseTag&reparseTagCloudMask == reparseTagCloud
}

// FS es lo que el detector necesita del disco (en tests es un mapa).
type FS interface {
	// Attrs devuelve atributos y reparse tag; ok=false si no existe.
	Attrs(path string) (attrs, reparseTag uint32, ok bool)
	// ReadSmall lee un archivo chico (desktop.ini).
	ReadSmall(path string) ([]byte, bool)
	// VolumeLabel devuelve la etiqueta del volumen que contiene path.
	VolumeLabel(path string) string
}

// Detector decide si una carpeta está sincronizada.
type Detector struct {
	Roots SyncSet
	FS    FS
}

// Synced informa si dir está dentro de una carpeta sincronizada. Combina
// las raíces declaradas (registro, info.json) con marcas en el disco: la
// unidad virtual de Google Drive, placeholders de Cloud Files, archivos de
// control de Dropbox y Google Drive y el desktop.ini que ponen los clientes
// en la raíz de su carpeta.
func (d *Detector) Synced(dir string) (SyncRoot, bool) {
	if r, ok := d.Roots.Covering(dir); ok {
		return r, true
	}
	if d.FS == nil {
		return SyncRoot{}, false
	}
	if strings.EqualFold(strings.TrimSpace(d.FS.VolumeLabel(dir)), "Google Drive") {
		return SyncRoot{Path: volumeOf(dir), Provider: ProviderGoogleDrive, Source: "volume_label"}, true
	}
	for _, a := range ancestors(dir) {
		if attrs, tag, ok := d.FS.Attrs(rootForm(a)); ok && IsCloudPlaceholder(attrs, tag) {
			return SyncRoot{Path: a, Provider: ProviderCloudFiles, Source: "placeholder"}, true
		}
		if _, _, ok := d.FS.Attrs(a + `\.dropbox`); ok {
			return SyncRoot{Path: a, Provider: ProviderDropbox, Source: "marker"}, true
		}
		for _, m := range []string{`\.tmp.drivedownload`, `\.tmp.driveupload`} {
			if _, _, ok := d.FS.Attrs(a + m); ok {
				return SyncRoot{Path: a, Provider: ProviderGoogleDrive, Source: "marker"}, true
			}
		}
		if b, ok := d.FS.ReadSmall(a + `\desktop.ini`); ok {
			if p := providerFromDesktopINI(b); p != "" {
				return SyncRoot{Path: a, Provider: p, Source: "desktop_ini"}, true
			}
		}
	}
	return SyncRoot{}, false
}

// providerFromDesktopINI reconoce el desktop.ini que dejan los clientes de
// sincronización en su carpeta raíz (ícono y CLSID del cliente).
func providerFromDesktopINI(b []byte) string {
	s := strings.ToLower(decodeText(b))
	switch {
	case strings.Contains(s, "googledrivefs"), strings.Contains(s, "googledrivesync"), strings.Contains(s, `\google\drive`):
		return ProviderGoogleDrive
	case strings.Contains(s, "dropbox"):
		return ProviderDropbox
	case strings.Contains(s, "onedrive.exe"), strings.Contains(s, `\microsoft onedrive\`):
		return ProviderOneDrive
	}
	return ""
}

// decodeText decodifica UTF-16LE (con BOM) o bytes ANSI/UTF-8.
func decodeText(b []byte) string {
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		u := make([]uint16, 0, len(b)/2)
		for i := 2; i+1 < len(b); i += 2 {
			u = append(u, uint16(b[i])|uint16(b[i+1])<<8)
		}
		return string(utf16.Decode(u))
	}
	return string(b)
}

// ancestors devuelve dir y sus padres hasta la raíz del volumen (incluida).
func ancestors(dir string) []string {
	d := strings.TrimRight(dir, `\`)
	var out []string
	for d != "" {
		out = append(out, d)
		i := strings.LastIndexByte(d, '\\')
		if i <= 0 {
			break
		}
		parent := d[:i]
		if strings.HasPrefix(d, `\\`) && strings.Count(parent, `\`) < 3 {
			break // no subir más allá de \\servidor\share
		}
		d = parent
	}
	return out
}

// rootForm convierte "C:" en "C:\" ("C:" a secas es el directorio actual de C:).
func rootForm(p string) string {
	if len(p) == 2 && p[1] == ':' {
		return p + `\`
	}
	return p
}

func volumeOf(p string) string {
	if len(p) >= 2 && p[1] == ':' {
		return p[:2] + `\`
	}
	return p
}
