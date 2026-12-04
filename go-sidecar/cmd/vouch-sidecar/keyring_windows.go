//go:build windows

package main

import (
	"errors"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

var (
	advapi32     = syscall.NewLazyDLL("advapi32.dll")
	procCredRead = advapi32.NewProc("CredReadW")
	procCredFree = advapi32.NewProc("CredFree")
)

const credTypeGeneric = 1

// credential is the CREDENTIALW structure.
type credential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        syscall.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

// readWindowsCredential reads the generic credential Python's keyring
// package saves for (service, account): its target is "account@service", or
// plain "service" when that entry's user name is account. The text is saved
// as UTF-16.
func readWindowsCredential(service, account string) (string, error) {
	if text, err := readCredential(account+"@"+service, ""); err == nil {
		return text, nil
	}
	return readCredential(service, account)
}

func readCredential(targetName, user string) (string, error) {
	target, err := syscall.UTF16PtrFromString(targetName)
	if err != nil {
		return "", err
	}
	var cred *credential
	ok, _, _ := procCredRead.Call(uintptr(unsafe.Pointer(target)), credTypeGeneric, 0, uintptr(unsafe.Pointer(&cred)))
	if ok == 0 || cred == nil {
		return "", errors.New("no such entry in the Windows Credential Manager")
	}
	defer procCredFree.Call(uintptr(unsafe.Pointer(cred)))
	if user != "" && (cred.UserName == nil || utf16PtrToString(cred.UserName) != user) {
		return "", errors.New("no such entry in the Windows Credential Manager")
	}
	size := int(cred.CredentialBlobSize)
	if size == 0 || size%2 != 0 {
		return "", errors.New("the entry is not text")
	}
	blob := unsafe.Slice(cred.CredentialBlob, size)
	units := make([]uint16, size/2)
	for i := range units {
		units[i] = uint16(blob[2*i]) | uint16(blob[2*i+1])<<8
	}
	return string(utf16.Decode(units)), nil
}

func utf16PtrToString(p *uint16) string {
	var units []uint16
	for ptr := unsafe.Pointer(p); ; ptr = unsafe.Add(ptr, 2) {
		u := *(*uint16)(ptr)
		if u == 0 {
			break
		}
		units = append(units, u)
	}
	return string(utf16.Decode(units))
}
