//go:build windows

package canary

import (
	"errors"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/rccollecting/ransomware-shield/contracts/gen/go/shieldv1"
)

// Inventory es lo que se descubre del equipo en cada escaneo.
type Inventory struct {
	Profiles []Profile
	Volumes  []string
	Shares   []Share
	Roots    SyncSet
}

const (
	profileListKey   = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`
	syncRootMgrKey   = `SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager`
	userShellFolders = `Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`
	oneDriveAccounts = `Software\Microsoft\OneDrive\Accounts`
)

// Discover arma el inventario real: perfiles de usuarios reales, volúmenes
// fijos, shares locales y raíces de sincronización.
func Discover() (Inventory, error) {
	var inv Inventory
	var errs []error
	profiles, err := DiscoverProfiles()
	if err != nil {
		errs = append(errs, err)
	}
	inv.Profiles = profiles
	inv.Volumes = FixedVolumes()
	shares, err := LocalShares()
	if err != nil {
		errs = append(errs, err)
	}
	inv.Shares = shares
	inv.Roots = CollectSyncRoots(profiles)
	return inv, errors.Join(errs...)
}

// isUserSID filtra cuentas de usuarios reales (locales, de dominio y de
// Entra ID); deja afuera SYSTEM, LocalService, NetworkService y copias .bak.
func isUserSID(sid string) bool {
	if strings.HasSuffix(strings.ToLower(sid), ".bak") {
		return false
	}
	return strings.HasPrefix(sid, "S-1-5-21-") || strings.HasPrefix(sid, "S-1-12-1-")
}

// DiscoverProfiles lee ProfileList y resuelve las carpetas de cada usuario.
// Solo lee las colmenas de usuario ya cargadas (sesión iniciada): nunca
// carga colmenas de otros usuarios.
func DiscoverProfiles() ([]Profile, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, profileListKey, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return nil, fmt.Errorf("ProfileList: %w", err)
	}
	defer k.Close()
	sids, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return nil, err
	}
	sort.Strings(sids)
	var out []Profile
	for _, sid := range sids {
		if !isUserSID(sid) {
			continue
		}
		sk, err := registry.OpenKey(k, sid, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		raw, _, err := sk.GetStringValue("ProfileImagePath")
		sk.Close()
		if err != nil || raw == "" {
			continue
		}
		root, err := registry.ExpandString(raw)
		if err != nil || !dirExists(root) {
			continue
		}
		out = append(out, Profile{SID: sid, Root: root, Folders: userFolders(sid, root)})
	}
	return out, nil
}

// userFolders resuelve Documentos, Escritorio e Imágenes del usuario.
func userFolders(sid, root string) map[string]string {
	f := map[string]string{
		shieldv1.CanaryDocuments: filepath.Join(root, "Documents"),
		shieldv1.CanaryDesktop:   filepath.Join(root, "Desktop"),
		shieldv1.CanaryPictures:  filepath.Join(root, "Pictures"),
	}
	k, err := registry.OpenKey(registry.USERS, sid+`\`+userShellFolders, registry.QUERY_VALUE)
	if err != nil {
		return f // colmena no cargada: carpetas por defecto
	}
	defer k.Close()
	env := userEnv(sid)
	env["USERPROFILE"] = root
	for loc, name := range map[string]string{
		shieldv1.CanaryDocuments: "Personal",
		shieldv1.CanaryDesktop:   "Desktop",
		shieldv1.CanaryPictures:  "My Pictures",
	} {
		if v, _, err := k.GetStringValue(name); err == nil && v != "" {
			if p := expandFor(v, env); p != "" {
				f[loc] = p
			}
		}
	}
	return f
}

// userEnv lee HKU\<SID>\Environment (OneDrive, OneDriveCommercial...).
func userEnv(sid string) map[string]string {
	env := map[string]string{}
	k, err := registry.OpenKey(registry.USERS, sid+`\Environment`, registry.QUERY_VALUE)
	if err != nil {
		return env
	}
	defer k.Close()
	names, _ := k.ReadValueNames(-1)
	for _, n := range names {
		if v, _, err := k.GetStringValue(n); err == nil {
			env[strings.ToUpper(n)] = v
		}
	}
	return env
}

// expandFor expande %VAR% con las variables del usuario y, si no están,
// con las del sistema. Devuelve "" si queda alguna sin resolver.
func expandFor(s string, env map[string]string) string {
	var b strings.Builder
	for {
		i := strings.IndexByte(s, '%')
		if i < 0 {
			b.WriteString(s)
			break
		}
		j := strings.IndexByte(s[i+1:], '%')
		if j < 0 {
			b.WriteString(s)
			break
		}
		b.WriteString(s[:i])
		name := s[i+1 : i+1+j]
		v, ok := env[strings.ToUpper(name)]
		if !ok {
			switch strings.ToUpper(name) {
			case "SYSTEMDRIVE", "SYSTEMROOT", "WINDIR", "PUBLIC", "PROGRAMDATA":
				v, ok = os.LookupEnv(name)
			}
		}
		if !ok {
			return ""
		}
		b.WriteString(v)
		s = s[i+2+j:]
	}
	return filepath.Clean(b.String())
}

// FixedVolumes devuelve las raíces de los volúmenes fijos con letra.
func FixedVolumes() []string {
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return nil
	}
	var out []string
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		root := string(rune('A'+i)) + `:\`
		p, _ := windows.UTF16PtrFromString(root)
		if windows.GetDriveType(p) != windows.DRIVE_FIXED {
			continue
		}
		out = append(out, root)
	}
	return out
}

var (
	modNetapi32      = windows.NewLazySystemDLL("netapi32.dll")
	procNetShareEnum = modNetapi32.NewProc("NetShareEnum")
)

// shareInfo2 es SHARE_INFO_2.
type shareInfo2 struct {
	Netname     *uint16
	Type        uint32
	Remark      *uint16
	Permissions uint32
	MaxUses     uint32
	CurrentUses uint32
	Path        *uint16
	Passwd      *uint16
}

const (
	stypeDisktree  = 0
	stypeSpecial   = 0x80000000
	stypeTemporary = 0x40000000
	nerrSuccess    = 0
	errorMoreData  = 234
)

// excludedShares nunca reciben canarios: replican a otros equipos
// (SYSVOL, NETLOGON) o son del sistema.
var excludedShares = map[string]bool{"sysvol": true, "netlogon": true, "print$": true}

// LocalShares enumera los shares de disco locales que no son
// administrativos (C$, ADMIN$, IPC$) ni del sistema.
func LocalShares() ([]Share, error) {
	var buf *byte
	var read, total, resume uint32
	var out []Share
	sysRoot := strings.ToLower(os.Getenv("SystemRoot"))
	for {
		r, _, _ := procNetShareEnum.Call(0, 2, uintptr(unsafe.Pointer(&buf)), 0xFFFFFFFF,
			uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
		if r != nerrSuccess && r != errorMoreData {
			return out, fmt.Errorf("NetShareEnum: %w", windows.Errno(r))
		}
		if buf != nil {
			infos := unsafe.Slice((*shareInfo2)(unsafe.Pointer(buf)), read)
			for _, si := range infos {
				name := windows.UTF16PtrToString(si.Netname)
				path := windows.UTF16PtrToString(si.Path)
				if si.Type&0xFF != stypeDisktree || si.Type&(stypeSpecial|stypeTemporary) != 0 {
					continue
				}
				lp := strings.ToLower(path)
				if excludedShares[strings.ToLower(name)] || path == "" || (sysRoot != "" && strings.HasPrefix(lp, sysRoot)) {
					continue
				}
				if !dirExists(path) {
					continue
				}
				out = append(out, Share{Name: name, Path: path})
			}
			windows.NetApiBufferFree(buf)
			buf = nil
		}
		if r != errorMoreData {
			break
		}
	}
	return out, nil
}

// CollectSyncRoots junta las raíces de sincronización declaradas:
// SyncRootManager (Cloud Files API, todos los usuarios), cuentas de OneDrive
// y variables OneDrive* de cada usuario con sesión, e info.json de Dropbox.
func CollectSyncRoots(profiles []Profile) SyncSet {
	var set SyncSet
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, syncRootMgrKey, registry.ENUMERATE_SUB_KEYS); err == nil {
		ids, _ := k.ReadSubKeyNames(-1)
		for _, id := range ids {
			uk, err := registry.OpenKey(k, id+`\UserSyncRoots`, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			names, _ := uk.ReadValueNames(-1)
			for _, n := range names {
				if p, _, err := uk.GetStringValue(n); err == nil && p != "" {
					set = append(set, SyncRoot{Path: p, Provider: ProviderFromSyncRootID(id), Source: "syncrootmanager"})
				}
			}
			uk.Close()
		}
		k.Close()
	}
	for _, pr := range profiles {
		if k, err := registry.OpenKey(registry.USERS, pr.SID+`\`+oneDriveAccounts, registry.ENUMERATE_SUB_KEYS); err == nil {
			accts, _ := k.ReadSubKeyNames(-1)
			for _, a := range accts {
				ak, err := registry.OpenKey(k, a, registry.QUERY_VALUE)
				if err != nil {
					continue
				}
				if p, _, err := ak.GetStringValue("UserFolder"); err == nil && p != "" {
					set = append(set, SyncRoot{Path: p, Provider: ProviderOneDrive, Source: "onedrive_account"})
				}
				ak.Close()
			}
			k.Close()
		}
		for n, v := range userEnv(pr.SID) {
			if strings.HasPrefix(n, "ONEDRIVE") && v != "" {
				set = append(set, SyncRoot{Path: v, Provider: ProviderOneDrive, Source: "user_env"})
			}
		}
		for _, rel := range []string{`AppData\Local\Dropbox\info.json`, `AppData\Roaming\Dropbox\info.json`} {
			if b, err := os.ReadFile(filepath.Join(pr.Root, rel)); err == nil {
				for _, p := range ParseDropboxInfo(b) {
					set = append(set, SyncRoot{Path: p, Provider: ProviderDropbox, Source: "dropbox_info"})
				}
			}
		}
	}
	return set
}

// Fingerprint es un resumen barato de lo que cambia cuando un usuario
// inicia sesión o configura un cliente de sincronización: colmenas
// cargadas en HKU y claves de SyncRootManager.
func Fingerprint() string {
	h := fnv.New64a()
	for _, spec := range []struct {
		root registry.Key
		path string
	}{{registry.USERS, ""}, {registry.LOCAL_MACHINE, syncRootMgrKey}} {
		k, err := registry.OpenKey(spec.root, spec.path, registry.ENUMERATE_SUB_KEYS)
		if err != nil {
			continue
		}
		names, _ := k.ReadSubKeyNames(-1)
		k.Close()
		sort.Strings(names)
		for _, n := range names {
			h.Write([]byte(n))
			h.Write([]byte{0})
		}
	}
	return fmt.Sprintf("%x", h.Sum64())
}

func dirExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// winFS implementa FS para el detector.
type winFS struct{ labels map[string]string }

func (f *winFS) Attrs(p string) (uint32, uint32, bool) {
	pp, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return 0, 0, false
	}
	a, err := windows.GetFileAttributes(pp)
	if err != nil {
		return 0, 0, false
	}
	var tag uint32
	if a&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 && len(p) > 3 {
		var fd windows.Win32finddata
		if h, err := windows.FindFirstFile(pp, &fd); err == nil {
			tag = fd.Reserved0
			windows.FindClose(h)
		}
	}
	return a, tag, true
}

func (f *winFS) ReadSmall(p string) ([]byte, bool) {
	fh, err := os.Open(p)
	if err != nil {
		return nil, false
	}
	defer fh.Close()
	b := make([]byte, 64<<10)
	n, _ := fh.Read(b)
	return b[:n], n > 0
}

func (f *winFS) VolumeLabel(p string) string {
	if len(p) < 2 || p[1] != ':' {
		return ""
	}
	d := strings.ToUpper(p[:1])
	if l, ok := f.labels[d]; ok {
		return l
	}
	root, _ := windows.UTF16PtrFromString(d + `:\`)
	var label [windows.MAX_PATH + 1]uint16
	l := ""
	if windows.GetVolumeInformation(root, &label[0], uint32(len(label)), nil, nil, nil, nil, 0) == nil {
		l = windows.UTF16ToString(label[:])
	}
	if f.labels == nil {
		f.labels = map[string]string{}
	}
	f.labels[d] = l
	return l
}

// shortPath devuelve la ruta 8.3 de un archivo existente ("" si no tiene).
func shortPath(p string) string {
	pp, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return ""
	}
	buf := make([]uint16, windows.MAX_PATH)
	n, err := windows.GetShortPathName(pp, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) > len(buf) {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

// pathAliases devuelve las formas corta y larga de una ruta existente.
func pathAliases(p string) []string { return []string{shortPath(p), longPath(p)} }

// longPath resuelve una ruta con componentes 8.3 a la larga.
func longPath(p string) string {
	pp, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return ""
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetLongPathName(pp, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) > len(buf) {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}
