//go:build windows

package sign

import (
	"encoding/hex"
	"errors"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wintrust = windows.NewLazySystemDLL("wintrust.dll")

	procProvData       = wintrust.NewProc("WTHelperProvDataFromStateData")
	procProvSigner     = wintrust.NewProc("WTHelperGetProvSignerFromChain")
	procProvCert       = wintrust.NewProc("WTHelperGetProvCertFromChain")
	procCatAcquire     = wintrust.NewProc("CryptCATAdminAcquireContext2")
	procCatHash        = wintrust.NewProc("CryptCATAdminCalcHashFromFileHandle2")
	procCatEnum        = wintrust.NewProc("CryptCATAdminEnumCatalogFromHash")
	procCatInfo        = wintrust.NewProc("CryptCATCatalogInfoFromContext")
	procCatReleaseInfo = wintrust.NewProc("CryptCATAdminReleaseCatalogContext")
	procCatRelease     = wintrust.NewProc("CryptCATAdminReleaseContext")
)

// driverActionVerify is DRIVER_ACTION_VERIFY: the catalogs of the parts of
// Windows and of drivers.
var driverActionVerify = windows.GUID{Data1: 0xF750E6C3, Data2: 0x38EE, Data3: 0x11D1,
	Data4: [8]byte{0x85, 0xE5, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE}}

var errNotSigned = errors.New("the file is not signed")

// verify checks the signature of a file and returns the name of the
// signer. A program can carry its signature itself, as most programs do,
// or be listed in a signed catalog, as the programs of Windows are.
func verify(path string) (string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	file := windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: p}
	if name, err := trust(windows.WTD_CHOICE_FILE, unsafe.Pointer(&file)); err == nil {
		return name, nil
	}
	return verifyCatalog(p)
}

// trust asks Windows whether it accepts a signature, and whose it is.
// Nothing is fetched from the network for it: with outgoing connections
// blocked that would not work, and sfw4win would block itself. So Windows
// does not check whether the certificate was withdrawn.
func trust(choice uint32, info unsafe.Pointer) (string, error) {
	data := windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_NONE,
		UnionChoice:                     choice,
		FileOrCatalogOrBlobOrSgnrOrCert: info,
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		ProvFlags:                       windows.WTD_CACHE_ONLY_URL_RETRIEVAL | windows.WTD_REVOCATION_CHECK_NONE,
	}
	action := windows.WINTRUST_ACTION_GENERIC_VERIFY_V2
	err := windows.WinVerifyTrustEx(windows.InvalidHWND, &action, &data)
	name := ""
	if err == nil {
		name = signer(data.StateData)
	}
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	windows.WinVerifyTrustEx(windows.InvalidHWND, &action, &data)
	switch {
	case err != nil:
		return "", err
	case name == "":
		return "", errors.New("the signature has no name")
	}
	return name, nil
}

// providerCert is the start of CRYPT_PROVIDER_CERT.
type providerCert struct {
	size uint32
	cert *windows.CertContext
}

// signer returns the name on the certificate that signed, from what
// Windows kept of a check.
func signer(state windows.Handle) string {
	if procProvData.Find() != nil || procProvSigner.Find() != nil || procProvCert.Find() != nil {
		return ""
	}
	data, _, _ := procProvData.Call(uintptr(state))
	if data == 0 {
		return ""
	}
	sgnr, _, _ := procProvSigner.Call(data, 0, 0, 0) // the first signer, not a counter signer
	if sgnr == 0 {
		return ""
	}
	found, _, _ := procProvCert.Call(sgnr, 0) // its own certificate
	if found == 0 {
		return ""
	}
	// The cast keeps go vet quiet: the memory is of Windows.
	pc := *(**providerCert)(unsafe.Pointer(&found))
	if pc.cert == nil {
		return ""
	}
	var buf [256]uint16
	n := windows.CertGetNameString(pc.cert, windows.CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nil, &buf[0], uint32(len(buf)))
	if n <= 1 {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

// catalogInfo is CATALOG_INFO.
type catalogInfo struct {
	size uint32
	file [windows.MAX_PATH]uint16
}

// winTrustCatalogInfo is WINTRUST_CATALOG_INFO.
type winTrustCatalogInfo struct {
	size           uint32
	catalogVersion uint32
	catalogPath    *uint16
	memberTag      *uint16
	memberPath     *uint16
	memberFile     windows.Handle
	hash           *byte
	hashSize       uint32
	catalogContext uintptr
	catAdmin       uintptr
}

// verifyCatalog looks for a file in the signed catalogs of Windows, by
// its hash, and checks the signature of the catalog that lists it.
func verifyCatalog(path *uint16) (string, error) {
	for _, proc := range []*windows.LazyProc{procCatAcquire, procCatHash, procCatEnum, procCatInfo, procCatReleaseInfo, procCatRelease} {
		if err := proc.Find(); err != nil {
			return "", err
		}
	}
	file, err := windows.CreateFile(path, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(file)

	// Windows 10 and 11 list their files by SHA-256; older catalogs by
	// SHA-1, which is what no name asks for.
	last := errNotSigned
	for _, algorithm := range []string{"SHA256", ""} {
		var alg *uint16
		if algorithm != "" {
			alg, _ = windows.UTF16PtrFromString(algorithm)
		}
		name, err := inCatalog(path, file, alg)
		if err == nil {
			return name, nil
		}
		last = err
	}
	return "", last
}

func inCatalog(path *uint16, file windows.Handle, algorithm *uint16) (string, error) {
	var admin uintptr
	r, _, callErr := procCatAcquire.Call(uintptr(unsafe.Pointer(&admin)), uintptr(unsafe.Pointer(&driverActionVerify)),
		uintptr(unsafe.Pointer(algorithm)), 0, 0)
	if r == 0 || admin == 0 {
		return "", callErr
	}
	defer procCatRelease.Call(admin, 0)

	hash := make([]byte, 64)
	size := uint32(len(hash))
	r, _, callErr = procCatHash.Call(admin, uintptr(file), uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&hash[0])), 0)
	if r == 0 || size == 0 || int(size) > len(hash) {
		return "", callErr
	}
	hash = hash[:size]

	found, _, _ := procCatEnum.Call(admin, uintptr(unsafe.Pointer(&hash[0])), uintptr(size), 0, 0)
	if found == 0 {
		return "", errNotSigned
	}
	defer procCatReleaseInfo.Call(admin, found, 0)

	var cat catalogInfo
	cat.size = uint32(unsafe.Sizeof(cat))
	if r, _, callErr = procCatInfo.Call(found, uintptr(unsafe.Pointer(&cat)), 0); r == 0 {
		return "", callErr
	}
	tag, err := windows.UTF16PtrFromString(strings.ToUpper(hex.EncodeToString(hash)))
	if err != nil {
		return "", err
	}
	info := winTrustCatalogInfo{
		catalogPath: &cat.file[0],
		memberTag:   tag,
		memberPath:  path,
		memberFile:  file,
		hash:        &hash[0],
		hashSize:    size,
		catAdmin:    admin,
	}
	info.size = uint32(unsafe.Sizeof(info))
	return trust(windows.WTD_CHOICE_CATALOG, unsafe.Pointer(&info))
}
