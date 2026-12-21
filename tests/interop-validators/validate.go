// The Go validator. Runs inside a Go container with the standard library alone, over the fixture
// directory the exporter wrote (read-only), driven by its manifest.tsv:
//
//	GOTOOLCHAIN=local go run validate.go /fixtures
//
// crypto/x509 verifies ML-DSA from Go 1.27. Prints one line per check,
// "PASS|FAIL|SKIP <case> <check> <detail>", and lines starting with "#" for context. Exits 1 on
// any FAIL. A case with a certificate or CRL whose signature algorithm crypto/x509 does not know
// is skipped, so a later Go that adds one starts checking it without a change here.
package main

import (
	"bufio"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

var failures int

func result(status, name, check, detail string) {
	fmt.Printf("%s %s %s %s\n", status, name, check, strings.ReplaceAll(detail, "\n", " "))
	if status == "FAIL" {
		failures++
	}
}

func block(dir, file, label string) ([]byte, error) {
	data, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode(data)
	if b == nil || b.Type != label {
		return nil, fmt.Errorf("%s holds no %s PEM block", file, label)
	}
	return b.Bytes, nil
}

func cert(dir, file string) (*x509.Certificate, error) {
	der, err := block(dir, file, "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func crl(dir, file string) (*x509.RevocationList, error) {
	der, err := block(dir, file, "X509 CRL")
	if err != nil {
		return nil, err
	}
	return x509.ParseRevocationList(der)
}

func exists(dir, file string) bool {
	_, err := os.Stat(filepath.Join(dir, file))
	return err == nil
}

// unknownAlgorithms names the files whose signature algorithm crypto/x509 does not know.
func unknownAlgorithms(dir string) []string {
	var unknown []string
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		f := e.Name()
		switch {
		case strings.HasSuffix(f, ".crl.pem"):
			if l, err := crl(dir, f); err == nil && l.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
				unknown = append(unknown, f)
			}
		case strings.HasSuffix(f, ".pem") && !strings.HasSuffix(f, ".key.pem"):
			if c, err := cert(dir, f); err == nil && c.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
				unknown = append(unknown, f)
			}
		}
	}
	return unknown
}

func parse(dir, name string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	n := 0
	for _, e := range entries {
		f := e.Name()
		switch {
		case strings.HasSuffix(f, ".crl.pem"):
			if _, err := crl(dir, f); err != nil {
				return fmt.Errorf("%s: %w", f, err)
			}
			n++
		case strings.HasSuffix(f, ".pem") && !strings.HasSuffix(f, ".key.pem"):
			if _, err := cert(dir, f); err != nil {
				return fmt.Errorf("%s: %w", f, err)
			}
			n++
		}
	}
	result("PASS", name, "parse", fmt.Sprintf("%d certificates and CRLs parsed by crypto/x509 (structure only; no signature checked)", n))
	return nil
}

func verify(dir, file string, usage x509.ExtKeyUsage) error {
	root, err := cert(dir, "root.pem")
	if err != nil {
		return err
	}
	issuing, err := cert(dir, "issuing.pem")
	if err != nil {
		return err
	}
	c, err := cert(dir, file)
	if err != nil {
		return err
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	intermediates.AddCert(issuing)
	opts := x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{usage}}
	if usage == x509.ExtKeyUsageServerAuth {
		opts.DNSName = "leaf.interop.test"
	}
	_, err = c.Verify(opts)
	return err
}

func chain(dir, name string) error {
	var done []string
	if exists(dir, "leaf.pem") {
		if err := verify(dir, "leaf.pem", x509.ExtKeyUsageServerAuth); err != nil {
			return fmt.Errorf("leaf.pem: %w", err)
		}
		done = append(done, "leaf.pem (serverAuth, leaf.interop.test)")
	}
	for _, f := range []string{"ocsp-responder.pem", "tsa.pem", "kem.pem", "held.pem"} {
		if !exists(dir, f) {
			continue
		}
		if err := verify(dir, f, x509.ExtKeyUsageAny); err != nil {
			return fmt.Errorf("%s: %w", f, err)
		}
		done = append(done, f)
	}
	result("PASS", name, "chain", "Certificate.Verify to root.pem through issuing.pem: "+strings.Join(done, ", "))
	return nil
}

func crlSignature(dir, name string) error {
	for _, pair := range [][2]string{{"root.crl.pem", "root.pem"}, {"issuing.crl.pem", "issuing.pem"}} {
		l, err := crl(dir, pair[0])
		if err != nil {
			return err
		}
		issuer, err := cert(dir, pair[1])
		if err != nil {
			return err
		}
		if err := l.CheckSignatureFrom(issuer); err != nil {
			return fmt.Errorf("%s under %s: %w", pair[0], pair[1], err)
		}
	}
	result("PASS", name, "crl-signature", "RevocationList.CheckSignatureFrom: root.crl.pem under root.pem, issuing.crl.pem under issuing.pem")
	return nil
}

func crlLists(dir, name, issuingSerial, rootSerial string) error {
	for _, pair := range [][2]string{{"issuing.crl.pem", issuingSerial}, {"root.crl.pem", rootSerial}} {
		l, err := crl(dir, pair[0])
		if err != nil {
			return err
		}
		want, ok := new(big.Int).SetString(pair[1], 16)
		if !ok {
			return fmt.Errorf("manifest serial %q is not hexadecimal", pair[1])
		}
		found := false
		for _, entry := range l.RevokedCertificateEntries {
			if entry.SerialNumber.Cmp(want) == 0 {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("%s does not list %s", pair[0], pair[1])
		}
	}
	result("PASS", name, "crl-lists-revoked", "issuing.crl.pem lists "+issuingSerial+", root.crl.pem lists "+rootSerial)
	return nil
}

func kemCert(dir, name string) error {
	c, err := cert(dir, "kem.pem")
	if err != nil {
		return err
	}
	if c.KeyUsage != x509.KeyUsageKeyEncipherment {
		return fmt.Errorf("kem.pem's key usage is %b, not keyEncipherment alone", c.KeyUsage)
	}
	key := "crypto/x509 has no type for its ML-KEM key"
	if c.PublicKeyAlgorithm != x509.UnknownPublicKeyAlgorithm {
		key = "crypto/x509 reads its key as " + c.PublicKeyAlgorithm.String()
	}
	result("PASS", name, "kem-cert", "kem.pem: key usage keyEncipherment only ("+key+")")
	return nil
}

func main() {
	fixtures := os.Args[1]
	fmt.Printf("# go %s %s/%s\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
	file, err := os.Open(filepath.Join(fixtures, "manifest.tsv"))
	if err != nil {
		result("FAIL", "-", "manifest", err.Error())
		os.Exit(1)
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		name, family, checks, issuingSerial, rootSerial, description := f[0], f[1], strings.Split(f[2], ","), f[3], f[4], f[6]
		dir := filepath.Join(fixtures, name)
		fmt.Printf("# case %s (%s): %s\n", name, family, description)
		if family == "scep" {
			for _, check := range checks {
				result("SKIP", name, check, "a SCEP answer is CMS, which the standard library does not read; the OpenSSL validators check it")
			}
			continue
		}
		unknown := unknownAlgorithms(dir)
		for _, check := range checks {
			if len(unknown) > 0 && check != "parse" {
				result("SKIP", name, check, runtime.Version()+" crypto/x509 does not know the signature algorithm of "+strings.Join(unknown, ", "))
				continue
			}
			var err error
			switch check {
			case "parse":
				err = parse(dir, name)
			case "chain":
				err = chain(dir, name)
			case "crl-signature":
				err = crlSignature(dir, name)
			case "crl-lists-revoked":
				err = crlLists(dir, name, issuingSerial, rootSerial)
			case "kem-cert":
				err = kemCert(dir, name)
			case "chain-strict":
				result("SKIP", name, check, "an OpenSSL option; Certificate.Verify is the chain check")
			case "crl-check":
				result("SKIP", name, check, "crypto/x509 does not apply CRLs to path validation")
			case "ocsp-good", "ocsp-revoked":
				result("SKIP", name, check, "OCSP is not in the standard library (golang.org/x/crypto/ocsp is not used: no dependencies)")
			case "timestamp", "p7b", "kem-key", "cms-decrypt", "delivered-key":
				result("SKIP", name, check, "the standard library has no CMS, PKCS#7 or RFC 3161")
			default:
				result("SKIP", name, check, "not a check this validator knows")
			}
			if err != nil {
				result("FAIL", name, check, err.Error())
			}
		}
	}
	if err := scanner.Err(); err != nil {
		result("FAIL", "-", "manifest", err.Error())
	}
	if failures > 0 {
		os.Exit(1)
	}
}
