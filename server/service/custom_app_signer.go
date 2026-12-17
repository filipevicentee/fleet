package service

// CUSTOM: appcatalog. Reads who signed an installer file (Windows: Authenticode on .exe
// and .msi; Mac: the certificate inside a .pkg). The server only reads the name, to show
// it and to tell devices whom to expect: whether Windows or macOS TRUSTS that signature
// is checked on the device, by the system itself, right before installing.

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1" //nolint:gosec // a certificate's thumbprint, as Windows names certificates
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/sassoftware/relic/v8/lib/comdoc"
	"github.com/smallstep/pkcs7"
)

// customAppSigner is the certificate an installer was signed with.
type customAppSigner struct {
	// Name is the certificate's common name: "Mozilla Corporation",
	// "Developer ID Installer: Google LLC (EQHXZ8M8AV)".
	Name string
	// Thumbprint is the SHA-1 of the certificate, in capitals, as Windows shows it.
	Thumbprint string
	// SubjectID is the SHA-256 of the certificate's whole subject (organization, place,
	// country, ...) as it is encoded in the certificate. A renewed certificate of the same
	// vendor has the same one; a look-alike with only the same name does not.
	SubjectID string
}

var errCustomAppNotSigned = errors.New("the file is not signed")

// customReadAppSigner returns errCustomAppNotSigned for a file without a signature. Any
// other error means the signature is there and could not be read.
func customReadAppSigner(path, kind string) (*customAppSigner, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var cert *x509.Certificate
	switch kind {
	case customAppKindEXE:
		der, err := customReadPESignature(f)
		if err != nil {
			return nil, err
		}
		if cert, err = customPKCS7Signer(der); err != nil {
			return nil, err
		}
	case customAppKindMSI:
		der, err := customReadMSISignature(f)
		if err != nil {
			return nil, err
		}
		if cert, err = customPKCS7Signer(der); err != nil {
			return nil, err
		}
	case customAppKindMSIX:
		der, err := customReadMSIXSignature(path)
		if err != nil {
			return nil, err
		}
		if cert, err = customPKCS7Signer(der); err != nil {
			return nil, err
		}
	case customAppKindPKG:
		if cert, err = customReadPKGCertificate(f); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("unknown kind of installer")
	}
	if cert == nil {
		return nil, errCustomAppNotSigned
	}
	name := cert.Subject.CommonName
	if name == "" && len(cert.Subject.Organization) > 0 {
		name = cert.Subject.Organization[0]
	}
	if name == "" {
		return nil, errors.New("the signing certificate has no name")
	}
	sum := sha1.Sum(cert.Raw) //nolint:gosec // see the import
	subject := sha256.Sum256(cert.RawSubject)
	return &customAppSigner{
		Name: name, Thumbprint: strings.ToUpper(hex.EncodeToString(sum[:])), SubjectID: hex.EncodeToString(subject[:]),
	}, nil
}

// customPKCS7Signer returns the certificate an Authenticode signature was made with.
func customPKCS7Signer(der []byte) (*x509.Certificate, error) {
	p7, err := pkcs7.Parse(der)
	if err != nil {
		return nil, err
	}
	cert := p7.GetOnlySigner()
	if cert == nil {
		return nil, errors.New("the signature does not name one signer")
	}
	return cert, nil
}

// customReadPESignature returns the signature block of a Windows program (.exe): the
// first entry of its certificate table.
func customReadPESignature(f io.ReaderAt) ([]byte, error) {
	const maxSignature = 16 << 20
	u32 := func(off int64) (uint32, error) {
		b := make([]byte, 4)
		if _, err := f.ReadAt(b, off); err != nil {
			return 0, err
		}
		return binary.LittleEndian.Uint32(b), nil
	}
	peOff, err := u32(0x3C)
	if err != nil {
		return nil, err
	}
	sig, err := u32(int64(peOff))
	if err != nil || sig != 0x00004550 { // "PE\0\0"
		return nil, errors.New("not a Windows program")
	}
	opt := int64(peOff) + 24
	magic := make([]byte, 2)
	if _, err := f.ReadAt(magic, opt); err != nil {
		return nil, err
	}
	var dirs int64
	switch binary.LittleEndian.Uint16(magic) {
	case 0x10b:
		dirs = opt + 96
	case 0x20b:
		dirs = opt + 112
	default:
		return nil, errors.New("not a Windows program")
	}
	count, err := u32(dirs - 4)
	if err != nil {
		return nil, err
	}
	if count < 5 {
		return nil, errCustomAppNotSigned
	}
	// Entry 4 is the certificate table; unlike the others it gives a place in the file.
	tableOff, err := u32(dirs + 4*8)
	if err != nil {
		return nil, err
	}
	tableSize, err := u32(dirs + 4*8 + 4)
	if err != nil {
		return nil, err
	}
	if tableOff == 0 || tableSize < 8 {
		return nil, errCustomAppNotSigned
	}
	length, err := u32(int64(tableOff))
	if err != nil {
		return nil, err
	}
	if length < 8 || length > tableSize || length > maxSignature {
		return nil, errors.New("the certificate table is damaged")
	}
	der := make([]byte, length-8)
	if _, err := f.ReadAt(der, int64(tableOff)+8); err != nil {
		return nil, err
	}
	return der, nil
}

// customReadMSISignature returns the signature stream of a Windows Installer file.
func customReadMSISignature(f io.ReaderAt) ([]byte, error) {
	doc, err := comdoc.ReadFile(f)
	if err != nil {
		return nil, err
	}
	entries, err := doc.ListDir(nil)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.Type != comdoc.DirStream || e.Name() != "\x05DigitalSignature" {
			continue
		}
		r, err := doc.ReadStream(e)
		if err != nil {
			return nil, err
		}
		return io.ReadAll(io.LimitReader(r, 16<<20))
	}
	return nil, errCustomAppNotSigned
}

// customReadPKGCertificate reads the signer's certificate from a .pkg (a xar archive): the
// first certificate of the signature in its table of contents.
func customReadPKGCertificate(f io.ReaderAt) (*x509.Certificate, error) {
	var hdr struct {
		Magic            uint32
		HeaderSize       uint16
		Version          uint16
		CompressedSize   uint64
		UncompressedSize uint64
		HashType         uint32
	}
	if err := binary.Read(io.NewSectionReader(f, 0, 28), binary.BigEndian, &hdr); err != nil {
		return nil, err
	}
	const xarMagic, maxTOC = 0x78617221, 8 << 20
	if hdr.Magic != xarMagic || hdr.CompressedSize > maxTOC {
		return nil, errors.New("not a .pkg file")
	}
	zr, err := zlib.NewReader(io.NewSectionReader(f, int64(hdr.HeaderSize), int64(hdr.CompressedSize))) //nolint:gosec // bounded above
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	raw, err := io.ReadAll(io.LimitReader(zr, maxTOC))
	if err != nil {
		return nil, err
	}
	type signature struct {
		Certificates []string `xml:"KeyInfo>X509Data>X509Certificate"`
	}
	var toc struct {
		Signature  *signature `xml:"toc>signature"`
		XSignature *signature `xml:"toc>x-signature"`
	}
	if err := xml.NewDecoder(bytes.NewReader(raw)).Decode(&toc); err != nil {
		return nil, err
	}
	sig := toc.Signature
	if sig == nil {
		sig = toc.XSignature
	}
	if sig == nil || len(sig.Certificates) == 0 {
		return nil, errCustomAppNotSigned
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(sig.Certificates[0]), ""))
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}
