//go:build windows

package enrich

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/rccollecting/ransomware-shield/agent/internal/ports"
)

var (
	modWintrust                              = windows.NewLazySystemDLL("wintrust.dll")
	modCrypt32                               = windows.NewLazySystemDLL("crypt32.dll")
	procWTHelperProvDataFromStateData        = modWintrust.NewProc("WTHelperProvDataFromStateData")
	procWTHelperGetProvSignerFromChain       = modWintrust.NewProc("WTHelperGetProvSignerFromChain")
	procWTHelperGetProvCertFromChain         = modWintrust.NewProc("WTHelperGetProvCertFromChain")
	procCryptCATAdminAcquireContext2         = modWintrust.NewProc("CryptCATAdminAcquireContext2")
	procCryptCATAdminReleaseContext          = modWintrust.NewProc("CryptCATAdminReleaseContext")
	procCryptCATAdminCalcHashFromFileHandle2 = modWintrust.NewProc("CryptCATAdminCalcHashFromFileHandle2")
	procCryptCATAdminEnumCatalogFromHash     = modWintrust.NewProc("CryptCATAdminEnumCatalogFromHash")
	procCryptCATCatalogInfoFromContext       = modWintrust.NewProc("CryptCATCatalogInfoFromContext")
	procCryptCATAdminReleaseCatalogContext   = modWintrust.NewProc("CryptCATAdminReleaseCatalogContext")
	procCertNameToStrW                       = modCrypt32.NewProc("CertNameToStrW")
)

const (
	trustENoSignature       = 0x800B0100
	certX500NameStr         = 3
	certNameStrReverseFlag  = 0x02000000
	errInsufficientBufferWT = syscall.Errno(122)
)

// wintrustCatalogInfo es WINTRUST_CATALOG_INFO (Windows 8+, con hCatAdmin).
type wintrustCatalogInfo struct {
	Size               uint32
	CatalogVersion     uint32
	CatalogFilePath    *uint16
	MemberTag          *uint16
	MemberFilePath     *uint16
	MemberFile         windows.Handle
	CalculatedFileHash *byte
	CalculatedHashLen  uint32
	CatalogContext     uintptr
	CatAdmin           uintptr
}

// catalogInfo es CATALOG_INFO.
type catalogInfo struct {
	Size        uint32
	CatalogFile [windows.MAX_PATH]uint16
}

// VerifySigner verifica Authenticode con WinVerifyTrust: primero la firma
// embebida y, si no hay, la de catálogo (binarios de Windows). Sin
// revocación en línea: el agente decide sin red.
func VerifySigner(path string) (ports.SignerInfo, error) {
	info, err := verifyEmbedded(path)
	if err == nil {
		return info, nil
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && uint32(errno) == trustENoSignature {
		ci, cerr := verifyCatalog(path)
		if cerr == nil {
			return ci, nil
		}
		return ports.SignerInfo{}, cerr
	}
	return info, err
}

func verifyEmbedded(path string) (ports.SignerInfo, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return ports.SignerInfo{}, err
	}
	fi := windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: p}
	data := windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_NONE,
		UnionChoice:                     windows.WTD_CHOICE_FILE,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&fi),
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		ProvFlags:                       windows.WTD_CACHE_ONLY_URL_RETRIEVAL | windows.WTD_REVOCATION_CHECK_NONE,
	}
	return runTrust(&data)
}

// runTrust llama a WinVerifyTrust, lee el firmante y cierra el estado.
func runTrust(data *windows.WinTrustData) (ports.SignerInfo, error) {
	verr := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	subject := ""
	if data.StateData != 0 {
		subject = signerSubject(data.StateData)
	}
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	if verr != nil {
		return ports.SignerInfo{Verified: false, Subject: subject}, verr
	}
	return ports.SignerInfo{Verified: subject != "", Subject: subject}, nil
}

// signerSubject saca el sujeto del certificado del firmante:
// "CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US".
func signerSubject(state windows.Handle) string {
	provData, _, _ := procWTHelperProvDataFromStateData.Call(uintptr(state))
	if provData == 0 {
		return ""
	}
	sgnr, _, _ := procWTHelperGetProvSignerFromChain.Call(provData, 0, 0, 0)
	if sgnr == 0 {
		return ""
	}
	cert, _, _ := procWTHelperGetProvCertFromChain.Call(sgnr, 0)
	if cert == 0 {
		return ""
	}
	// CRYPT_PROVIDER_CERT: DWORD cbStruct; PCCERT_CONTEXT pCert; ...
	pc := *(**windows.CertContext)(unsafe.Add(sysPtr(cert), unsafe.Sizeof(uintptr(0))))
	if pc == nil || pc.CertInfo == nil {
		return ""
	}
	blob := &pc.CertInfo.Subject
	flags := uintptr(certX500NameStr | certNameStrReverseFlag)
	n, _, _ := procCertNameToStrW.Call(windows.X509_ASN_ENCODING, uintptr(unsafe.Pointer(blob)), flags, 0, 0)
	if n <= 1 {
		return ""
	}
	buf := make([]uint16, n)
	procCertNameToStrW.Call(windows.X509_ASN_ENCODING, uintptr(unsafe.Pointer(blob)), flags, uintptr(unsafe.Pointer(&buf[0])), n)
	return windows.UTF16ToString(buf)
}

// sysPtr reinterpreta un puntero devuelto por una API de Windows (memoria
// que no maneja Go) sin la conversión uintptr->unsafe.Pointer que vet marca.
func sysPtr(u uintptr) unsafe.Pointer { return *(*unsafe.Pointer)(unsafe.Pointer(&u)) }

func verifyCatalog(path string) (ports.SignerInfo, error) {
	f, err := windows.Open(path, windows.O_RDONLY, 0)
	if err != nil {
		return ports.SignerInfo{}, err
	}
	defer windows.CloseHandle(f)
	var lastErr error = errors.New("sin catálogo")
	for _, alg := range []string{"SHA256", "SHA1"} {
		info, err := verifyCatalogAlg(path, f, alg)
		if err == nil {
			return info, nil
		}
		lastErr = err
	}
	return ports.SignerInfo{}, lastErr
}

func verifyCatalogAlg(path string, f windows.Handle, alg string) (ports.SignerInfo, error) {
	algp, _ := windows.UTF16PtrFromString(alg)
	var admin uintptr
	r, _, e := procCryptCATAdminAcquireContext2.Call(uintptr(unsafe.Pointer(&admin)), 0, uintptr(unsafe.Pointer(algp)), 0, 0)
	if r == 0 {
		return ports.SignerInfo{}, fmt.Errorf("CryptCATAdminAcquireContext2: %w", e)
	}
	defer procCryptCATAdminReleaseContext.Call(admin, 0)
	if _, err := windows.Seek(f, 0, 0); err != nil {
		return ports.SignerInfo{}, err
	}
	hash := make([]byte, 64)
	n := uint32(len(hash))
	r, _, e = procCryptCATAdminCalcHashFromFileHandle2.Call(admin, uintptr(f), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&hash[0])), 0)
	if r == 0 {
		return ports.SignerInfo{}, fmt.Errorf("CryptCATAdminCalcHashFromFileHandle2: %w", e)
	}
	hash = hash[:n]
	catInfo, _, _ := procCryptCATAdminEnumCatalogFromHash.Call(admin, uintptr(unsafe.Pointer(&hash[0])), uintptr(n), 0, 0)
	if catInfo == 0 {
		return ports.SignerInfo{}, fmt.Errorf("sin catálogo %s para %s", alg, path)
	}
	defer procCryptCATAdminReleaseCatalogContext.Call(admin, catInfo, 0)
	ci := catalogInfo{Size: uint32(unsafe.Sizeof(catalogInfo{}))}
	r, _, e = procCryptCATCatalogInfoFromContext.Call(catInfo, uintptr(unsafe.Pointer(&ci)), 0)
	if r == 0 {
		return ports.SignerInfo{}, fmt.Errorf("CryptCATCatalogInfoFromContext: %w", e)
	}
	tag, _ := windows.UTF16PtrFromString(strings.ToUpper(hex.EncodeToString(hash)))
	pp, _ := windows.UTF16PtrFromString(path)
	wci := wintrustCatalogInfo{
		Size:               uint32(unsafe.Sizeof(wintrustCatalogInfo{})),
		CatalogFilePath:    &ci.CatalogFile[0],
		MemberTag:          tag,
		MemberFilePath:     pp,
		MemberFile:         f,
		CalculatedFileHash: &hash[0],
		CalculatedHashLen:  n,
		CatAdmin:           admin,
	}
	data := windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_NONE,
		UnionChoice:                     windows.WTD_CHOICE_CATALOG,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&wci),
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		ProvFlags:                       windows.WTD_CACHE_ONLY_URL_RETRIEVAL | windows.WTD_REVOCATION_CHECK_NONE,
	}
	return runTrust(&data)
}
