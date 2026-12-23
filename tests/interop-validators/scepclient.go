// The SCEP client validator. Reads the CertReps the product wrote with the code the micromdm
// SCEP client (scepclient 2.3.0) reads them with, github.com/smallstep/scep at the version that
// release pins, which run.sh names: it verifies the reply's signature, opens the envelope with
// the requester's key, and takes the certificate the client would save. That client enrolls RSA
// keys only, so the cases for an EC requester are skipped.
//
//	go run . /fixtures      (in a module that requires github.com/smallstep/scep)
//
// Prints one line per check, "PASS|FAIL|SKIP <case> <check> <detail>". Exits 1 on any FAIL.
package main

import (
	"bufio"
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/smallstep/scep"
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

// check reads every CertRep of one case the way scepclient does after a PKCSReq or a poll.
func check(name, dir string) {
	const what = "scep-client"
	keyDer, err := block(dir, "requester.key.pem", "PRIVATE KEY")
	if err != nil {
		result("FAIL", name, what, err.Error())
		return
	}
	parsed, err := x509.ParsePKCS8PrivateKey(keyDer)
	if err != nil {
		result("FAIL", name, what, "requester.key.pem: "+err.Error())
		return
	}
	key, isRsa := parsed.(*rsa.PrivateKey)
	if !isRsa {
		result("SKIP", name, what, "the micromdm client enrolls RSA keys only")
		return
	}
	ca, err := cert(dir, "ca.pem")
	if err == nil {
		_, err = cert(dir, "issued.pem")
	}
	if err != nil {
		result("FAIL", name, what, err.Error())
		return
	}
	requester, err := cert(dir, "requester.pem")
	if err != nil {
		result("FAIL", name, what, err.Error())
		return
	}
	issued, _ := cert(dir, "issued.pem")

	replies, _ := filepath.Glob(filepath.Join(dir, "certrep-*.der"))
	if len(replies) == 0 {
		result("FAIL", name, what, "no certrep-*.der in the case")
		return
	}
	for _, path := range replies {
		file := filepath.Base(path)
		data, err := os.ReadFile(path)
		if err != nil {
			result("FAIL", name, what, err.Error())
			return
		}
		msg, err := scep.ParsePKIMessage(data, scep.WithCACerts([]*x509.Certificate{ca}))
		if err != nil {
			result("FAIL", name, what, fmt.Sprintf("the client does not accept %s: %v", file, err))
			return
		}
		if msg.PKIStatus != scep.SUCCESS {
			result("FAIL", name, what, fmt.Sprintf("%s has pkiStatus %s, not SUCCESS", file, msg.PKIStatus))
			return
		}
		if err := msg.DecryptPKIEnvelope(requester, key); err != nil {
			result("FAIL", name, what, fmt.Sprintf("the client does not open the envelope of %s: %v", file, err))
			return
		}
		if msg.CertRepMessage == nil || msg.CertRepMessage.Certificate == nil {
			result("FAIL", name, what, fmt.Sprintf("the client finds no certificate in %s", file))
			return
		}
		if !bytes.Equal(msg.CertRepMessage.Certificate.Raw, issued.Raw) {
			result("FAIL", name, what, fmt.Sprintf("the certificate the client saves from %s is %q, not issued.pem",
				file, msg.CertRepMessage.Certificate.Subject.String()))
			return
		}
	}
	result("PASS", name, what, fmt.Sprintf("%d CertReps: signature accepted, envelope opened with requester.key.pem, the certificate saved is issued.pem", len(replies)))
}

func main() {
	fixtures := os.Args[1]
	file, err := os.Open(filepath.Join(fixtures, "manifest.tsv"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer file.Close()
	lines := bufio.NewScanner(file)
	lines.Buffer(make([]byte, 1<<20), 1<<20)
	for lines.Scan() {
		fields := strings.Split(lines.Text(), "\t")
		if strings.HasPrefix(lines.Text(), "#") || len(fields) < 2 || fields[1] != "scep" {
			continue
		}
		check(fields[0], filepath.Join(fixtures, fields[0]))
	}
	if failures > 0 {
		os.Exit(1)
	}
}
