//go:build windows

package enrich

import (
	"encoding/hex"
	"errors"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modWintrust = windows.NewLazySystemDLL("wintrust.dll")

	procCatAdminAcquire2   = modWintrust.NewProc("CryptCATAdminAcquireContext2")
	procCatAdminRelease    = modWintrust.NewProc("CryptCATAdminReleaseContext")
	procCatAdminCalcHash2  = modWintrust.NewProc("CryptCATAdminCalcHashFromFileHandle2")
	procCatAdminEnumCat    = modWintrust.NewProc("CryptCATAdminEnumCatalogFromHash")
	procCatAdminReleaseCat = modWintrust.NewProc("CryptCATAdminReleaseCatalogContext")
	procCatInfoFromContext = modWintrust.NewProc("CryptCATCatalogInfoFromContext")
	procProvDataFromState  = modWintrust.NewProc("WTHelperProvDataFromStateData")
	procProvSignerFromCh   = modWintrust.NewProc("WTHelperGetProvSignerFromChain")
	procProvCertFromCh     = modWintrust.NewProc("WTHelperGetProvCertFromChain")
)

var errNotSigned = errors.New("enrich: signature not verified")

// wintrustCatalogInfo mirrors WINTRUST_CATALOG_INFO.
type wintrustCatalogInfo struct {
	Size               uint32
	CatalogVersion     uint32
	CatalogFilePath    *uint16
	MemberTag          *uint16
	MemberFilePath     *uint16
	MemberFile         windows.Handle
	CalculatedFileHash *byte
	CalculatedHashSize uint32
	CatalogContext     uintptr
	CatAdmin           windows.Handle
}

// catalogInfo mirrors CATALOG_INFO.
type catalogInfo struct {
	Size        uint32
	CatalogFile [windows.MAX_PATH]uint16
}

// ptr converts a uintptr returned by a system call into a pointer without
// tripping the unsafe-pointer vet check; the memory is owned by the OS.
func ptr(r uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(&r)) }

// SignerOf verifies the Authenticode signature of path (embedded first, then
// catalog-signed, as most System32 binaries are) and returns the signer's
// simple display name. It never changes anything and needs no elevation. An
// unsigned or tampered file returns an error and an empty name.
func SignerOf(path string) (string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	fi := &windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: p}
	if name, err := verify(windows.WTD_CHOICE_FILE, unsafe.Pointer(fi)); err == nil {
		return name, nil
	}
	return signerFromCatalog(path)
}

func signerFromCatalog(path string) (string, error) {
	var admin windows.Handle
	if r, _, _ := procCatAdminAcquire2.Call(uintptr(unsafe.Pointer(&admin)), 0,
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("SHA256"))), 0, 0); r == 0 {
		return "", errNotSigned
	}
	defer procCatAdminRelease.Call(uintptr(admin), 0)

	f, err := windows.CreateFile(windows.StringToUTF16Ptr(path), windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(f)

	hash := make([]byte, 64)
	n := uint32(len(hash))
	if r, _, _ := procCatAdminCalcHash2.Call(uintptr(admin), uintptr(f), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&hash[0])), 0); r == 0 {
		return "", errNotSigned
	}
	hash = hash[:n]

	cat, _, _ := procCatAdminEnumCat.Call(uintptr(admin), uintptr(unsafe.Pointer(&hash[0])), uintptr(n), 0, 0)
	if cat == 0 {
		return "", errNotSigned
	}
	defer procCatAdminReleaseCat.Call(uintptr(admin), cat, 0)

	var ci catalogInfo
	ci.Size = uint32(unsafe.Sizeof(ci))
	if r, _, _ := procCatInfoFromContext.Call(cat, uintptr(unsafe.Pointer(&ci)), 0); r == 0 {
		return "", errNotSigned
	}
	tag := windows.StringToUTF16Ptr(strings.ToUpper(hex.EncodeToString(hash)))
	cc := &wintrustCatalogInfo{
		CatalogFilePath: &ci.CatalogFile[0], MemberTag: tag, MemberFilePath: windows.StringToUTF16Ptr(path),
		MemberFile: f, CalculatedFileHash: &hash[0], CalculatedHashSize: n, CatAdmin: admin,
	}
	cc.Size = uint32(unsafe.Sizeof(*cc))
	return verify(windows.WTD_CHOICE_CATALOG, unsafe.Pointer(cc))
}

func verify(choice uint32, info unsafe.Pointer) (string, error) {
	d := &windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_NONE,
		UnionChoice:                     choice,
		FileOrCatalogOrBlobOrSgnrOrCert: info,
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		ProvFlags:                       windows.WTD_CACHE_ONLY_URL_RETRIEVAL,
	}
	action := windows.WINTRUST_ACTION_GENERIC_VERIFY_V2
	verr := windows.WinVerifyTrustEx(windows.InvalidHWND, &action, d)
	defer func() {
		d.StateAction = windows.WTD_STATEACTION_CLOSE
		_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &action, d)
	}()
	if verr != nil {
		return "", verr
	}
	return leafName(d.StateData)
}

// leafName reads the signing certificate subject from the verification state.
func leafName(state windows.Handle) (string, error) {
	pd, _, _ := procProvDataFromState.Call(uintptr(state))
	if pd == 0 {
		return "", errNotSigned
	}
	sg, _, _ := procProvSignerFromCh.Call(pd, 0, 0, 0)
	if sg == 0 {
		return "", errNotSigned
	}
	pc, _, _ := procProvCertFromCh.Call(sg, 0)
	if pc == 0 {
		return "", errNotSigned
	}
	// CRYPT_PROVIDER_CERT: DWORD cbStruct; PCCERT_CONTEXT pCert.
	cert := *(**windows.CertContext)(unsafe.Add(ptr(pc), unsafe.Sizeof(uintptr(0))))
	if cert == nil {
		return "", errNotSigned
	}
	buf := make([]uint16, 256)
	n := windows.CertGetNameString(cert, windows.CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nil, &buf[0], uint32(len(buf)))
	if n <= 1 {
		return "", errNotSigned
	}
	return windows.UTF16ToString(buf), nil
}

// LiveImages lists the full image paths of running processes, readable
// without elevation where the OS allows, to warm the cache at startup.
func LiveImages() ([]string, error) {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)
	pe := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	seen := map[string]bool{}
	var out []string
	for err = windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		h, e := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pe.ProcessID)
		if e != nil {
			continue
		}
		buf := make([]uint16, windows.MAX_LONG_PATH)
		n := uint32(len(buf))
		if e := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); e == nil {
			if p := windows.UTF16ToString(buf[:n]); !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
		windows.CloseHandle(h)
	}
	return out, nil
}
