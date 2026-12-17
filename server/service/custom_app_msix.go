// CUSTOM: appcatalog. The .msix kind of installer: a ZIP file with AppxManifest.xml (what
// the package is: its name and version) and AppxSignature.p7x (who signed it). It is
// installed for every user of the device (Add-AppxProvisionedPackage) and takes no
// install options.
package service

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
)

const (
	customAppKindMSIX = "msix"

	customMSIXManifestName  = "AppxManifest.xml"
	customMSIXSignatureName = "AppxSignature.p7x"
	customMSIXManifestMax   = 4 << 20
	customMSIXSignatureMax  = 1 << 20
	// A ZIP's list of files is read into memory as a whole: no more than this is taken.
	customMSIXDirectoryMax = 16 << 20
	customMSIXEntriesMax   = 200_000
)

var (
	// As Windows allows a package's name: letters, digits, dots and dashes.
	customMSIXNameRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{2,49}$`)
	customMSIXVersionRE = regexp.MustCompile(`^[0-9]{1,5}(\.[0-9]{1,5}){1,3}$`)
)

// customMSIX is what an .msix says about itself.
type customMSIX struct {
	// Name is the package's own name ("com.tinyspeck.slackdesktop"): what Windows lists
	// the package under, whatever the version.
	Name        string
	Version     string
	DisplayName string
	signature   []byte
}

var errCustomNotMSIX = errors.New("not an .msix file")

// customAppKindOfFile tells the kind of installer from what is in the file; the name it
// was uploaded under is not trusted.
func customAppKindOfFile(path string, head []byte) string {
	if kind := customAppSniffKind(head); kind != "" {
		return kind
	}
	if len(head) >= 4 && string(head[:4]) == "PK\x03\x04" {
		if _, err := customReadMSIX(path); err == nil {
			return customAppKindMSIX
		}
	}
	return ""
}

func customZipEntry(zr *zip.Reader, name string, limit int64) ([]byte, error) {
	for _, f := range zr.File {
		if f.Name != name {
			continue
		}
		if f.UncompressedSize64 > uint64(limit) { //nolint:gosec // a constant of ours
			return nil, errors.New(name + " is too large")
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		// The size in the ZIP's list is the file's own claim: read no more than the limit.
		data, err := io.ReadAll(io.LimitReader(rc, limit+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > limit {
			return nil, errors.New(name + " is too large")
		}
		return data, nil
	}
	return nil, errCustomNotMSIX
}

// customZipDirectoryOK reads the end of a ZIP file and says whether its list of files is
// of a size we are willing to read. A file made to exhaust the server's memory claims
// millions of entries; an installer has some thousands.
func customZipDirectoryOK(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return false
	}
	// The end record is in the last 22 bytes plus a comment of at most 65535.
	tail := make([]byte, min(st.Size(), 22+65535+20))
	if _, err := f.ReadAt(tail, st.Size()-int64(len(tail))); err != nil {
		return false
	}
	at := bytes.LastIndex(tail, []byte("PK\x05\x06"))
	if at < 0 || at+22 > len(tail) {
		return false
	}
	entries := uint64(binary.LittleEndian.Uint16(tail[at+10:]))
	size := uint64(binary.LittleEndian.Uint32(tail[at+12:]))
	if entries == 0xFFFF || size == 0xFFFFFFFF {
		// The large form: a pointer, right before the end record, to a second record.
		if at < 20 || string(tail[at-20:at-16]) != "PK\x06\x07" {
			return false
		}
		offset := binary.LittleEndian.Uint64(tail[at-12:])
		record := make([]byte, 56)
		if offset > uint64(st.Size()) { //nolint:gosec // a file's size
			return false
		}
		if _, err := f.ReadAt(record, int64(offset)); err != nil || string(record[:4]) != "PK\x06\x06" { //nolint:gosec // checked above
			return false
		}
		entries, size = binary.LittleEndian.Uint64(record[32:]), binary.LittleEndian.Uint64(record[40:])
	}
	return entries <= customMSIXEntriesMax && size <= customMSIXDirectoryMax
}

// customReadMSIX reads the manifest and the signature block of an .msix. Anything that is
// not a ZIP with both in it is errCustomNotMSIX.
func customReadMSIX(path string) (*customMSIX, error) {
	if !customZipDirectoryOK(path) {
		return nil, errCustomNotMSIX
	}
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, errCustomNotMSIX
	}
	defer zr.Close()
	manifest, err := customZipEntry(&zr.Reader, customMSIXManifestName, customMSIXManifestMax)
	if err != nil {
		return nil, errCustomNotMSIX
	}
	signature, err := customZipEntry(&zr.Reader, customMSIXSignatureName, customMSIXSignatureMax)
	if err != nil {
		return nil, errCustomNotMSIX
	}
	var doc struct {
		Identity struct {
			Name    string `xml:"Name,attr"`
			Version string `xml:"Version,attr"`
		} `xml:"Identity"`
		Properties struct {
			DisplayName string `xml:"DisplayName"`
		} `xml:"Properties"`
	}
	if err := xml.NewDecoder(bytes.NewReader(manifest)).Decode(&doc); err != nil {
		return nil, errCustomNotMSIX
	}
	if !customMSIXNameRE.MatchString(doc.Identity.Name) || !customMSIXVersionRE.MatchString(doc.Identity.Version) {
		return nil, errCustomNotMSIX
	}
	display := strings.TrimSpace(doc.Properties.DisplayName)
	// "ms-resource:..." is a name kept in the package's own resources, not a name.
	if display == "" || strings.HasPrefix(strings.ToLower(display), "ms-resource:") {
		display = doc.Identity.Name
	}
	return &customMSIX{Name: doc.Identity.Name, Version: doc.Identity.Version, DisplayName: display, signature: signature}, nil
}

// customReadMSIXSignature returns the PKCS #7 block of an .msix: the signature file is
// "PKCX" followed by it.
func customReadMSIXSignature(path string) ([]byte, error) {
	pkg, err := customReadMSIX(path)
	if err != nil {
		return nil, err
	}
	if len(pkg.signature) <= 4 || string(pkg.signature[:4]) != "PKCX" {
		return nil, errors.New("the .msix signature has an unknown form")
	}
	return pkg.signature[4:], nil
}
