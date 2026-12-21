#!/bin/sh
#
# The OpenSSL validator. Runs inside the OpenSSL container, over the fixture directory the
# exporter wrote (read-only), driven by its manifest.tsv:
#
#   sh openssl.sh /fixtures
#
# Prints one line per check, "PASS|FAIL|SKIP <case> <check> <detail>", and lines starting with
# "#" for context (the version, and the output of a failed command). Exits 1 on any FAIL.
set -eu

F="${1:?usage: openssl.sh <fixture directory>}"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
failures=0
TAB="$(printf '\t')"

result() {
    printf '%s %s %s %s\n' "$1" "$2" "$3" "$4"
    if [ "$1" = FAIL ]; then failures=$((failures + 1)); fi
}

# show <file>: the last lines of a failed command's output, as context lines.
show() {
    tail -n 15 "$1" | sed 's/^/#     /'
}

# run <log> <command...>: runs the command with its output in <log>; its exit status.
run() {
    log="$1"
    shift
    "$@" </dev/null >"$log" 2>&1
}

version="$(openssl version)"
echo "# $version"
echo "# $(openssl version -d -m 2>/dev/null | tr '\n' ' ')"
number="$(echo "$version" | awk '{print $2}')"
major="${number%%.*}"
rest="${number#*.}"
minor="$(echo "${rest%%.*}" | sed 's/[^0-9].*//')"
if [ "$major" -lt 3 ] || { [ "$major" -eq 3 ] && [ "$minor" -lt 5 ]; }; then
    result FAIL - openssl-version "OpenSSL $number is older than 3.5, the first with ML-DSA, SLH-DSA and ML-KEM in the default provider"
    exit 1
fi

# openssl cms opens KEMRecipientInfo (RFC 9629) from 3.6.0 (CHANGES.md, "Added KEMRecipientInfo").
# OPENSSL_REQUIRE_KEMRI=1 makes an older version a failure rather than a reason to skip.
kemri=no
if [ "$major" -gt 3 ] || [ "$minor" -ge 6 ]; then kemri=yes; fi
if [ "${OPENSSL_REQUIRE_KEMRI:-0}" = 1 ] && [ "$kemri" != yes ]; then
    result FAIL - openssl-version "OpenSSL $number cannot open KEMRecipientInfo, which this run was asked to check (3.6.0 or later)"
    exit 1
fi

openssl list -signature-algorithms >"$T/sigalgs" 2>&1 || true

# implements <oid>: whether the default provider lists a signature algorithm with this OID.
implements() {
    grep -q "$1[,} ]" "$T/sigalgs"
}

check_parse() {
    c="$1"
    d="$F/$c"
    n=0
    for f in "$d"/*.pem; do
        case "$f" in
            *.crl.pem) run "$T/out" openssl crl -in "$f" -noout -text ;;
            *.key.pem) run "$T/out" openssl pkey -in "$f" -noout ;;
            *) run "$T/out" openssl x509 -in "$f" -noout -text ;;
        esac || { result FAIL "$c" parse "openssl does not parse $(basename "$f")"; show "$T/out"; return; }
        n=$((n + 1))
    done
    result PASS "$c" parse "$n PEM files parsed (structure only; no signature checked)"
}

# verify_ok <log> <files...>: an "openssl verify" log says OK once for each file.
verify_ok() {
    log="$1"
    shift
    [ "$(grep -c ': OK$' "$log")" -eq "$#" ]
}

check_chain() {
    c="$1" check="$2" strict="$3"
    d="$F/$c"
    others=""
    for f in ocsp-responder.pem tsa.pem kem.pem held.pem; do
        if [ -f "$d/$f" ]; then others="$others $d/$f"; fi
    done
    if [ -f "$d/leaf.pem" ]; then
        # shellcheck disable=SC2086
        if ! run "$T/out" openssl verify $strict -purpose sslserver -CAfile "$d/root.pem" -untrusted "$d/issuing.pem" "$d/leaf.pem" \
            || ! verify_ok "$T/out" "$d/leaf.pem"; then
            result FAIL "$c" "$check" "leaf.pem does not verify as a TLS server certificate under root.pem${strict:+ with $strict}"
            show "$T/out"
            return
        fi
    fi
    # shellcheck disable=SC2086
    if [ -n "$others" ] && { ! run "$T/out" openssl verify $strict -CAfile "$d/root.pem" -untrusted "$d/issuing.pem" $others \
        || ! verify_ok "$T/out" $others; }; then
        result FAIL "$c" "$check" "$(echo $others | sed "s|$d/||g") do not all verify under root.pem${strict:+ with $strict}"
        show "$T/out"
        return
    fi
    result PASS "$c" "$check" "openssl verify${strict:+ $strict}: root, issuing CA$([ -f "$d/leaf.pem" ] && echo ', leaf.pem (purpose sslserver)')$(echo "$others" | sed "s|$d/| |g")"
}

check_crl_signature() {
    c="$1"
    d="$F/$c"
    for pair in "root.crl.pem root.pem" "issuing.crl.pem issuing.pem"; do
        set -- $pair
        if ! run "$T/out" openssl crl -in "$d/$1" -CAfile "$d/$2" -noout || ! grep -q "verify OK" "$T/out"; then
            result FAIL "$c" crl-signature "the signature of $1 does not verify under $2"
            show "$T/out"
            return
        fi
    done
    result PASS "$c" crl-signature "openssl crl -verify: root.crl.pem under root.pem, issuing.crl.pem under issuing.pem"
}

check_crl_lists() {
    c="$1" issuing_serial="$2" root_serial="$3"
    d="$F/$c"
    for pair in "issuing.crl.pem $issuing_serial" "root.crl.pem $root_serial"; do
        set -- $pair
        run "$T/out" openssl crl -in "$d/$1" -noout -text || { result FAIL "$c" crl-lists-revoked "openssl does not read $1"; show "$T/out"; return; }
        if ! grep -q "Serial Number: $2\$" "$T/out"; then
            result FAIL "$c" crl-lists-revoked "$1 does not list serial $2"
            show "$T/out"
            return
        fi
    done
    result PASS "$c" crl-lists-revoked "issuing.crl.pem lists $issuing_serial, root.crl.pem lists $root_serial"
}

check_crl_check() {
    c="$1"
    d="$F/$c"
    cat "$d/root.crl.pem" "$d/issuing.crl.pem" >"$T/crls.pem"
    if ! run "$T/out" openssl verify -crl_check_all -CRLfile "$T/crls.pem" -CAfile "$d/root.pem" -untrusted "$d/issuing.pem" "$d/leaf.pem" \
        || ! verify_ok "$T/out" "$d/leaf.pem"; then
        result FAIL "$c" crl-check "leaf.pem is not accepted with -crl_check_all against both CRLs"
        show "$T/out"
        return
    fi
    for pair in "revoked.pem -crl_check_all" "root-revoked.pem -crl_check"; do
        set -- $pair
        if run "$T/out" openssl verify "$2" -CRLfile "$T/crls.pem" -CAfile "$d/root.pem" -untrusted "$d/issuing.pem" "$d/$1" \
            || ! grep -q "certificate revoked" "$T/out"; then
            result FAIL "$c" crl-check "$1 is not reported revoked by openssl verify $2"
            show "$T/out"
            return
        fi
    done
    result PASS "$c" crl-check "openssl verify -crl_check_all: leaf.pem OK; revoked.pem and root-revoked.pem: certificate revoked"
}

check_ocsp() {
    c="$1" check="$2" cert="$3" expect="$4"
    d="$F/$c"
    cat "$d/issuing.pem" >"$T/other.pem"
    if [ -f "$d/ocsp-responder.pem" ]; then cat "$d/ocsp-responder.pem" >>"$T/other.pem"; fi
    if ! run "$T/out" openssl ocsp -respin "$d/$check.resp.der" -issuer "$d/issuing.pem" -cert "$d/$cert" \
        -CAfile "$d/root.pem" -verify_other "$T/other.pem" -no_nonce; then
        result FAIL "$c" "$check" "openssl ocsp does not accept $check.resp.der"
        show "$T/out"
    elif ! grep -q "Response verify OK" "$T/out"; then
        result FAIL "$c" "$check" "openssl ocsp did not report the response verified"
        show "$T/out"
    elif ! grep -q "^$d/$cert: $expect\$" "$T/out"; then
        result FAIL "$c" "$check" "the response does not say $cert is $expect"
        show "$T/out"
    else
        result PASS "$c" "$check" "openssl ocsp: signature, delegated responder chained to root.pem, $cert: $expect"
    fi
}

# The token is checked with ts -verify first. That command verifies through OpenSSL's PKCS#7
# code, which does not verify ML-DSA, SLH-DSA or RSA-PSS signatures (openssl issue #27339), so
# where it refuses, the token is checked as CMS: cms -verify of its signature and of the TSA
# certificate's chain with the timeStamping purpose, then the message imprint against ts.data.
check_timestamp() {
    c="$1"
    d="$F/$c"
    if run "$T/out" openssl ts -verify -data "$d/ts.data" -in "$d/ts.tsr" -CAfile "$d/root.pem" -untrusted "$d/issuing.pem" \
        && grep -q "Verification: OK" "$T/out"; then
        result PASS "$c" timestamp "openssl ts -verify: token over ts.data, TSA certificate chained to root.pem"
        return
    fi
    echo "#   openssl ts -verify refused the token; checking it as CMS. Its output:"
    show "$T/out"
    if ! run "$T/out" openssl ts -reply -in "$d/ts.tsr" -token_out -out "$T/token.der"; then
        result FAIL "$c" timestamp "openssl ts -reply cannot extract the token from ts.tsr"
        show "$T/out"
        return
    fi
    if ! run "$T/out" openssl cms -verify -binary -inform DER -in "$T/token.der" -CAfile "$d/root.pem" -certfile "$d/issuing.pem" \
        -purpose timestampsign -out "$T/tstinfo.der"; then
        result FAIL "$c" timestamp "openssl cms -verify does not accept the token's signature or the TSA certificate's chain"
        show "$T/out"
        return
    fi
    run "$T/out" openssl cms -cmsout -print -inform DER -in "$T/token.der" || true
    if ! grep -q "id-smime-ct-TSTInfo" "$T/out"; then
        result FAIL "$c" timestamp "the token's content type is not id-ct-TSTInfo"
        return
    fi
    digest="$(openssl dgst -sha256 -r "$d/ts.data" </dev/null | cut -c1-64)"
    if ! od -An -tx1 -v "$T/tstinfo.der" | tr -d ' \n' | grep -q "$digest"; then
        result FAIL "$c" timestamp "the TSTInfo does not carry the SHA-256 of ts.data"
        return
    fi
    result PASS "$c" timestamp "openssl cms -verify of the token (ts -verify cannot: PKCS#7 path), TSA chained to root.pem with purpose timestampsign, imprint = SHA-256 of ts.data; ESSCertID binding not checked on this path"
}

check_p7b() {
    c="$1"
    d="$F/$c"
    if ! run "$T/out" openssl pkcs7 -inform DER -in "$d/chain.p7b" -print_certs -out "$T/p7b.pem"; then
        result FAIL "$c" p7b "openssl pkcs7 does not read chain.p7b"
        show "$T/out"
        return
    fi
    n="$(grep -c "BEGIN CERTIFICATE" "$T/p7b.pem" || true)"
    if [ "$n" != 3 ]; then
        result FAIL "$c" p7b "chain.p7b carries $n certificates, not 3"
        return
    fi
    cp "$d/leaf.pem" "$T/leaf.pem"
    if ! run "$T/out" openssl verify -CAfile "$d/root.pem" -untrusted "$T/p7b.pem" "$T/leaf.pem" || ! verify_ok "$T/out" "$T/leaf.pem"; then
        result FAIL "$c" p7b "leaf.pem does not verify with the certificates of chain.p7b"
        show "$T/out"
        return
    fi
    result PASS "$c" p7b "openssl pkcs7 -print_certs: 3 certificates; leaf.pem verifies with them under root.pem"
}

check_kem_cert() {
    c="$1" set="$2"
    d="$F/$c"
    run "$T/out" openssl x509 -in "$d/kem.pem" -noout -text || { result FAIL "$c" kem-cert "openssl does not read kem.pem"; show "$T/out"; return; }
    if ! grep -Eiq "Public Key Algorithm: *($set|id-alg-$set)\$" "$T/out"; then
        result FAIL "$c" kem-cert "kem.pem does not carry an $set key"
        show "$T/out"
        return
    fi
    run "$T/out" openssl x509 -in "$d/kem.pem" -noout -ext keyUsage || { result FAIL "$c" kem-cert "kem.pem has no key usage"; show "$T/out"; return; }
    usages="$(sed -n '2p' "$T/out" | sed 's/^ *//; s/ *$//')"
    if [ "$usages" != "Key Encipherment" ]; then
        result FAIL "$c" kem-cert "kem.pem key usage is '$usages', not keyEncipherment alone (RFC 9935 section 5)"
        return
    fi
    result PASS "$c" kem-cert "kem.pem: $set public key, key usage keyEncipherment only"
}

check_kem_key() {
    c="$1"
    d="$F/$c"
    if ! run "$T/out" openssl pkey -in "$d/kem-recipient.key.pem" -pubout -out "$T/from-key.pem"; then
        result FAIL "$c" kem-key "openssl does not read the PKCS#8 of kem-recipient.key.pem"
        show "$T/out"
        return
    fi
    openssl x509 -in "$d/kem.pem" -noout -pubkey </dev/null >"$T/from-cert.pem"
    if ! cmp -s "$T/from-key.pem" "$T/from-cert.pem"; then
        result FAIL "$c" kem-key "the public key openssl derives from kem-recipient.key.pem is not the one kem.pem certifies"
        return
    fi
    result PASS "$c" kem-key "openssl pkey reads kem-recipient.key.pem; its public key is kem.pem's"
}

check_cms_decrypt() {
    c="$1"
    d="$F/$c"
    if [ "$kemri" != yes ]; then
        result SKIP "$c" cms-decrypt "OpenSSL $number does not open KEMRecipientInfo (RFC 9629), which openssl cms reads from 3.6.0; the openssl-3.6 validator checks it"
        return
    fi
    if ! run "$T/out" openssl cms -decrypt -binary -inform DER -in "$d/delivery.p7m" -inkey "$d/kem-recipient.key.pem" -recip "$d/kem.pem" -out "$T/plain.bin"; then
        result FAIL "$c" cms-decrypt "openssl cms -decrypt does not open delivery.p7m with the recipient key"
        show "$T/out"
        openssl cms -cmsout -print -inform DER -in "$d/delivery.p7m" </dev/null 2>&1 | head -n 60 | sed 's/^/#     /'
        return
    fi
    if ! cmp -s "$T/plain.bin" "$d/delivery.expected.bin"; then
        result FAIL "$c" cms-decrypt "delivery.p7m opens, but not to delivery.expected.bin"
        return
    fi
    result PASS "$c" cms-decrypt "openssl cms -decrypt: AuthEnvelopedData with KEMRecipientInfo opens to delivery.expected.bin"
}

check_delivered_key() {
    c="$1"
    d="$F/$c"
    if [ "$kemri" != yes ]; then
        result SKIP "$c" delivered-key "depends on cms-decrypt, which OpenSSL $number cannot do"
        return
    fi
    if ! run "$T/out" openssl pkey -inform DER -in "$d/held-key.der" -pubout -out "$T/held-from-key.pem"; then
        result FAIL "$c" delivered-key "openssl does not read the PKCS#8 of the delivered key (held-key.der)"
        show "$T/out"
        return
    fi
    openssl x509 -in "$d/held.pem" -noout -pubkey </dev/null >"$T/held-from-cert.pem"
    if ! cmp -s "$T/held-from-key.pem" "$T/held-from-cert.pem"; then
        result FAIL "$c" delivered-key "the delivered key's public key is not the one held.pem certifies"
        return
    fi
    result PASS "$c" delivered-key "openssl pkey reads the delivered key; its public key is held.pem's"
}

# A SCEP answer (RFC 8894): every certrep-*.der of the case is a CertRep whose signature must
# verify under ca.pem, whose signed content is an EnvelopedData with one recipient of the kind
# expected (ktri for an RSA requester, kari for an elliptic-curve one) and an AES-CBC content
# encryption, which opens with the requester's key to a certs-only PKCS#7 that holds issued.pem.
check_scep_certrep() {
    c="$1" expect="$2"
    d="$F/$c"
    issued="$(sed '/^-----/d' "$d/issued.pem" | tr -d '\n')"
    n=0
    for f in "$d"/certrep-*.der; do
        [ -f "$f" ] || continue
        b="$(basename "$f" .der)"
        if ! run "$T/out" openssl cms -verify -binary -inform DER -in "$f" -CAfile "$d/ca.pem" -purpose any -out "$T/$b.p7m"; then
            result FAIL "$c" scep-certrep "openssl cms -verify does not accept the signature of $b.der under ca.pem"
            show "$T/out"
            return
        fi
        if ! run "$T/out" openssl cms -cmsout -print -inform DER -in "$T/$b.p7m"; then
            result FAIL "$c" scep-certrep "the signed content of $b.der is not a CMS message"
            show "$T/out"
            return
        fi
        if ! grep -q "contentType: pkcs7-envelopedData" "$T/out"; then
            result FAIL "$c" scep-certrep "the signed content of $b.der is not an EnvelopedData"
            show "$T/out"
            return
        fi
        if [ "$(grep -c "d\.[a-z]*ri:" "$T/out")" -ne 1 ] || ! grep -q "d\.$expect:" "$T/out"; then
            result FAIL "$c" scep-certrep "the envelope of $b.der does not have exactly one recipient, of type $expect"
            show "$T/out"
            return
        fi
        if ! grep -Eq "algorithm: aes-(128|192|256)-cbc " "$T/out"; then
            result FAIL "$c" scep-certrep "the envelope of $b.der is not encrypted with AES-CBC"
            grep -i "algorithm:" "$T/out" | sed 's/^/#     /'
            return
        fi
        if ! run "$T/out" openssl cms -decrypt -binary -inform DER -in "$T/$b.p7m" -inkey "$d/requester.key.pem" -recip "$d/requester.pem" -out "$T/$b.p7b"; then
            result FAIL "$c" scep-certrep "openssl cms -decrypt does not open the envelope of $b.der with requester.key.pem"
            show "$T/out"
            return
        fi
        if ! run "$T/out" openssl pkcs7 -inform DER -in "$T/$b.p7b" -print_certs -out "$T/$b.certs.pem"; then
            result FAIL "$c" scep-certrep "the envelope of $b.der does not open to a PKCS#7 openssl pkcs7 reads"
            show "$T/out"
            return
        fi
        if ! sed '/^-----/d; /^subject=/d; /^issuer=/d; /^$/d' "$T/$b.certs.pem" | tr -d '\n' | grep -qF "$issued"; then
            result FAIL "$c" scep-certrep "the PKCS#7 in the envelope of $b.der does not hold issued.pem"
            return
        fi
        n=$((n + 1))
    done
    if [ "$n" -eq 0 ]; then
        result FAIL "$c" scep-certrep "no certrep-*.der in the case"
        return
    fi
    result PASS "$c" scep-certrep "$n CertReps: openssl cms -verify under ca.pem (-purpose any), EnvelopedData with one $expect recipient and AES-CBC, cms -decrypt with requester.key.pem, certs-only PKCS#7 holding issued.pem"
}

while IFS="$TAB" read -r name family checks issuing_serial root_serial oids description; do
    case "$name" in '#'* | '') continue ;; esac
    echo "# case $name ($family): $description"
    missing=""
    if [ "$family" = composite ]; then
        for oid in $(echo "$oids" | tr ',' ' '); do
            implements "$oid" || missing="$missing $oid"
        done
    fi
    for check in $(echo "$checks" | tr ',' ' '); do
        if [ -n "$missing" ] && [ "$check" != parse ]; then
            result SKIP "$name" "$check" "OpenSSL $number implements no signature algorithm with OID${missing} (not in openssl list -signature-algorithms)"
            continue
        fi
        case "$check" in
            parse) check_parse "$name" ;;
            chain) check_chain "$name" chain "" ;;
            chain-strict) check_chain "$name" chain-strict -x509_strict ;;
            crl-signature) check_crl_signature "$name" ;;
            crl-lists-revoked) check_crl_lists "$name" "$issuing_serial" "$root_serial" ;;
            crl-check) check_crl_check "$name" ;;
            ocsp-good) check_ocsp "$name" ocsp-good leaf.pem good ;;
            ocsp-revoked) check_ocsp "$name" ocsp-revoked revoked.pem revoked ;;
            timestamp) check_timestamp "$name" ;;
            p7b) check_p7b "$name" ;;
            kem-cert) check_kem_cert "$name" "$(echo "$name" | sed 's/^\(ml-kem-[0-9]*\).*/\1/' | tr 'a-z' 'A-Z')" ;;
            kem-key) check_kem_key "$name" ;;
            cms-decrypt) check_cms_decrypt "$name" ;;
            delivered-key) check_delivered_key "$name" ;;
            scep-certrep) check_scep_certrep "$name" "$(case "$name" in scep-certrep-rsa*) echo ktri ;; *) echo kari ;; esac)" ;;
            *) result SKIP "$name" "$check" "not a check this validator knows" ;;
        esac
    done
done <"$F/manifest.tsv"

[ "$failures" -eq 0 ]
