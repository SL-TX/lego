package certcrypto

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"time"

	"golang.org/x/crypto/ocsp"
)

const (
	// OCSPGood means that the certificate is valid.
	OCSPGood = ocsp.Good
	// OCSPRevoked means that the certificate has been deliberately revoked.
	OCSPRevoked = ocsp.Revoked
	// OCSPUnknown means that the OCSP responder doesn't know about the certificate.
	OCSPUnknown = ocsp.Unknown
	// OCSPServerFailed means that the OCSP responder failed to process the request.
	OCSPServerFailed = ocsp.ServerFailed
)

// Constants for OCSP must staple.
var (
	tlsFeatureExtensionOID = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24}
	ocspMustStapleFeature  = []byte{0x30, 0x03, 0x02, 0x01, 0x05}

	// keyUsageExtensionOID is the object identifier of the KeyUsage extension (RFC 5280 section 4.2.1.3).
	keyUsageExtensionOID = asn1.ObjectIdentifier{2, 5, 29, 15}

	// extendedKeyUsageExtensionOID is the object identifier of the ExtendedKeyUsage extension (RFC 5280 section 4.2.1.12).
	extendedKeyUsageExtensionOID = asn1.ObjectIdentifier{2, 5, 29, 37}

	// snilsOID is the object identifier of the СНИЛС subject attribute (1.2.643.100.3).
	snilsOID = asn1.ObjectIdentifier{1, 2, 643, 100, 3}

	// innOID is the object identifier of the ИНН subject attribute (1.2.643.3.131.1.1).
	innOID = asn1.ObjectIdentifier{1, 2, 643, 3, 131, 1, 1}
)

type DERCertificateBytes []byte

// ParsePEMBundle parses a certificate bundle from top to bottom and returns
// a slice of x509 certificates. This function will error if no certificates are found.
func ParsePEMBundle(bundle []byte) ([]*x509.Certificate, error) {
	var (
		certificates []*x509.Certificate
		certDERBlock *pem.Block
	)

	for {
		certDERBlock, bundle = pem.Decode(bundle)
		if certDERBlock == nil {
			break
		}

		if certDERBlock.Type == "CERTIFICATE" {
			cert, err := x509.ParseCertificate(certDERBlock.Bytes)
			if err != nil {
				return nil, err
			}

			certificates = append(certificates, cert)
		}
	}

	if len(certificates) == 0 {
		return nil, errors.New("no certificates were found while parsing the bundle")
	}

	return certificates, nil
}

type CSROptions struct {
	Domain         string
	SAN            []string
	MustStaple     bool
	EmailAddresses []string

	// Country, if not empty, is added to the subject of the CSR.
	Country []string

	// SNILS and INN, if not empty, are added to the subject of the CSR as the
	// СНИЛС (OID 1.2.643.100.3) and ИНН (OID 1.2.643.3.131.1.1) attributes
	// required by the ИС НУЦ CA.
	SNILS string
	INN   string

	// KeyUsage, if non-zero, is added as a KeyUsage extension (RFC 5280 section 4.2.1.3)
	// to the extensions of the CSR.
	KeyUsage x509.KeyUsage

	// ExtendedKeyUsage, if non-empty, is added as an ExtendedKeyUsage extension
	// (RFC 5280 section 4.2.1.12) to the extensions of the CSR.
	ExtendedKeyUsage []x509.ExtKeyUsage
}

func CreateCSR(privateKey crypto.Signer, opts CSROptions) ([]byte, error) {
	var (
		dnsNames    []string
		ipAddresses []net.IP
	)

	for _, altname := range opts.SAN {
		if ip := net.ParseIP(altname); ip != nil {
			ipAddresses = append(ipAddresses, ip)
		} else {
			dnsNames = append(dnsNames, altname)
		}
	}

	template := x509.CertificateRequest{
		Subject:        pkix.Name{CommonName: opts.Domain},
		DNSNames:       dnsNames,
		EmailAddresses: opts.EmailAddresses,
		IPAddresses:    ipAddresses,
	}

	if len(opts.Country) > 0 {
		template.Subject.Country = opts.Country
	}

	if opts.SNILS != "" {
		template.Subject.ExtraNames = append(template.Subject.ExtraNames, pkix.AttributeTypeAndValue{
			Type:  snilsOID,
			Value: opts.SNILS,
		})
	}

	if opts.INN != "" {
		template.Subject.ExtraNames = append(template.Subject.ExtraNames, pkix.AttributeTypeAndValue{
			Type:  innOID,
			Value: opts.INN,
		})
	}

	if opts.KeyUsage != 0 {
		kuExtension, err := keyUsageExtension(opts.KeyUsage)
		if err != nil {
			return nil, err
		}

		template.ExtraExtensions = append(template.ExtraExtensions, kuExtension)
	}

	if len(opts.ExtendedKeyUsage) > 0 {
		ekuExtension, err := extendedKeyUsageExtension(opts.ExtendedKeyUsage)
		if err != nil {
			return nil, err
		}

		template.ExtraExtensions = append(template.ExtraExtensions, ekuExtension)
	}

	if opts.MustStaple {
		template.ExtraExtensions = append(template.ExtraExtensions, pkix.Extension{
			Id:    tlsFeatureExtensionOID,
			Value: ocspMustStapleFeature,
		})
	}

	return x509.CreateCertificateRequest(rand.Reader, &template, privateKey)
}

// keyUsageExtension returns the KeyUsage extension
// (RFC 5280 section 4.2.1.3) carrying the given key usage bits.
func keyUsageExtension(ku x509.KeyUsage) (pkix.Extension, error) {
	var value byte
	bitLength := 0
	for bit := 0; bit < 8; bit++ {
		if ku&(1<<uint(bit)) != 0 {
			value |= 1 << uint(7-bit)
			bitLength = bit + 1
		}
	}

	valueDER, err := asn1.Marshal(asn1.BitString{Bytes: []byte{value}, BitLength: bitLength})
	if err != nil {
		return pkix.Extension{}, err
	}

	return pkix.Extension{
		Id:    keyUsageExtensionOID,
		Value: valueDER,
	}, nil
}

// extKeyUsageOIDs maps an ExtKeyUsage to the associated OID (RFC 5280 section 4.2.1.12).
var extKeyUsageOIDs = map[x509.ExtKeyUsage]asn1.ObjectIdentifier{
	x509.ExtKeyUsageServerAuth: {1, 3, 6, 1, 5, 5, 7, 3, 1},
	x509.ExtKeyUsageClientAuth: {1, 3, 6, 1, 5, 5, 7, 3, 2},
}

// extendedKeyUsageExtension returns the ExtendedKeyUsage extension
// (RFC 5280 section 4.2.1.12) carrying the given key purpose OIDs.
func extendedKeyUsageExtension(ekus []x509.ExtKeyUsage) (pkix.Extension, error) {
	oids := make([]asn1.ObjectIdentifier, 0, len(ekus))
	for _, eku := range ekus {
		oid, ok := extKeyUsageOIDs[eku]
		if !ok {
			return pkix.Extension{}, fmt.Errorf("no OID found for extended key usage %d", eku)
		}

		oids = append(oids, oid)
	}

	valueDER, err := asn1.Marshal(oids)
	if err != nil {
		return pkix.Extension{}, err
	}

	return pkix.Extension{
		Id:    extendedKeyUsageExtensionOID,
		Value: valueDER,
	}, nil
}

func PEMEncode(data any) []byte {
	return pem.EncodeToMemory(PEMBlock(data))
}

func pemDecode(data []byte) (*pem.Block, error) {
	pemBlock, _ := pem.Decode(data)
	if pemBlock == nil {
		return nil, errors.New("PEM decode did not yield a valid block. Is the certificate in the right format?")
	}

	return pemBlock, nil
}

func PemDecodeTox509CSR(data []byte) (*x509.CertificateRequest, error) {
	pemBlock, err := pemDecode(data)
	if pemBlock == nil {
		return nil, err
	}

	if pemBlock.Type != "CERTIFICATE REQUEST" && pemBlock.Type != "NEW CERTIFICATE REQUEST" {
		return nil, errors.New("PEM block is not a certificate request")
	}

	return x509.ParseCertificateRequest(pemBlock.Bytes)
}

// ParsePEMCertificate returns Certificate from a PEM encoded certificate.
// The certificate has to be PEM encoded. Any other encodings like DER will fail.
func ParsePEMCertificate(cert []byte) (*x509.Certificate, error) {
	pemBlock, err := pemDecode(cert)
	if pemBlock == nil {
		return nil, err
	}

	// from a DER encoded certificate
	return x509.ParseCertificate(pemBlock.Bytes)
}

func GetCertificateMainDomain(cert *x509.Certificate) (string, error) {
	return getMainDomain(cert.Subject, cert.DNSNames, cert.IPAddresses)
}

func GetCSRMainDomain(cert *x509.CertificateRequest) (string, error) {
	return getMainDomain(cert.Subject, cert.DNSNames, cert.IPAddresses)
}

func getMainDomain(subject pkix.Name, dnsNames []string, ips []net.IP) (string, error) {
	if subject.CommonName == "" && len(dnsNames) == 0 && len(ips) == 0 {
		return "", errors.New("missing domain")
	}

	if subject.CommonName != "" {
		return subject.CommonName, nil
	}

	if len(dnsNames) > 0 {
		return dnsNames[0], nil
	}

	return ips[0].String(), nil
}

func ExtractDomains(cert *x509.Certificate) []string {
	var domains []string
	if cert.Subject.CommonName != "" {
		domains = append(domains, cert.Subject.CommonName)
	}

	// Check for SAN certificate
	for _, sanDomain := range cert.DNSNames {
		if sanDomain == cert.Subject.CommonName {
			continue
		}

		domains = append(domains, sanDomain)
	}

	commonNameIP := net.ParseIP(cert.Subject.CommonName)
	for _, sanIP := range cert.IPAddresses {
		if !commonNameIP.Equal(sanIP) {
			domains = append(domains, sanIP.String())
		}
	}

	return domains
}

func ExtractDomainsCSR(csr *x509.CertificateRequest) []string {
	var domains []string
	if csr.Subject.CommonName != "" {
		domains = append(domains, csr.Subject.CommonName)
	}

	// loop over the SubjectAltName DNS names
	for _, sanName := range csr.DNSNames {
		if slices.Contains(domains, sanName) {
			// Duplicate; skip this name
			continue
		}

		// Name is unique
		domains = append(domains, sanName)
	}

	cnip := net.ParseIP(csr.Subject.CommonName)
	for _, sanIP := range csr.IPAddresses {
		if !cnip.Equal(sanIP) {
			domains = append(domains, sanIP.String())
		}
	}

	return domains
}

func GeneratePemCert(privateKey *rsa.PrivateKey, domain string, extensions []pkix.Extension) ([]byte, error) {
	derBytes, err := generateDerCert(privateKey, time.Time{}, domain, extensions)
	if err != nil {
		return nil, err
	}

	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes}), nil
}

func generateDerCert(privateKey *rsa.PrivateKey, expiration time.Time, domain string, extensions []pkix.Extension) ([]byte, error) {
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)

	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return nil, err
	}

	if expiration.IsZero() {
		expiration = time.Now().AddDate(1, 0, 0)
	}

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: "ACME Challenge TEMP",
		},
		NotBefore: time.Now(),
		NotAfter:  expiration,

		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		ExtraExtensions:       extensions,
	}

	// handling SAN filling as type suspected
	if ip := net.ParseIP(domain); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{domain}
	}

	return x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
}
