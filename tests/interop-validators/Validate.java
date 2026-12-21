// The JDK validator. Runs inside a JDK container with the single-file source launcher, over the
// fixture directory the exporter wrote (read-only), driven by its manifest.tsv:
//
//   java Validate.java /fixtures                                   # the JDK's own providers
//   java -cp bcprov-jdk18on.jar Validate.java /fixtures bc         # BouncyCastle for Java
//
// Without "bc" no library is on the class path. With it, every certificate, CRL, path and
// signature goes through the BouncyCastle provider, for Composite ML-DSA (RFC 10073), which the
// JDK does not implement, and for the controls; the other cases are the JDK run's. Prints one line per check,
// "PASS|FAIL|SKIP <case> <check> <detail>", and lines starting with "#" for context. Exits 1 on
// any FAIL. A case whose signature algorithms the JDK does not implement is skipped, by object
// identifier, so a later JDK that adds one starts checking it without a change here.

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.NoSuchAlgorithmException;
import java.security.Signature;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXParameters;
import java.security.cert.PKIXRevocationChecker;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class Validate {
    static int failures = 0;
    static CertificateFactory factory;
    /** The provider every operation names: "BC" in the BouncyCastle run, null for the JDK's own. */
    static String provider;

    static void result(String status, String name, String check, String detail) {
        System.out.println(status + " " + name + " " + check + " " + detail.replace('\n', ' ').replace('\r', ' '));
        if (status.equals("FAIL")) failures++;
    }

    public static void main(String[] args) throws Exception {
        Path fixtures = Path.of(args[0]);
        System.out.println("# java " + System.getProperty("java.version") + " (" + System.getProperty("java.vendor") + ", "
            + System.getProperty("java.vm.name") + " " + System.getProperty("java.vm.version") + ")");
        if (Runtime.version().feature() < 24) {
            result("FAIL", "-", "java-version", "Java " + Runtime.version() + " is older than 24, the first with ML-DSA (JEP 497)");
            System.exit(1);
        }
        if (args.length > 1 && args[1].equals("bc")) {
            java.security.Provider bc = (java.security.Provider) Class.forName("org.bouncycastle.jce.provider.BouncyCastleProvider")
                .getDeclaredConstructor().newInstance();
            java.security.Security.addProvider(bc);
            provider = bc.getName();
            System.out.println("# provider " + bc.getName() + " " + bc.getVersionStr() + ": " + bc.getInfo());
            factory = CertificateFactory.getInstance("X.509", provider);
        } else {
            factory = CertificateFactory.getInstance("X.509");
        }
        for (String line : Files.readAllLines(fixtures.resolve("manifest.tsv"))) {
            if (line.isBlank() || line.startsWith("#")) continue;
            String[] f = line.split("\t", -1);
            runCase(fixtures.resolve(f[0]), f[0], f[1], f[2].split(","), f[3], f[4], f[5].split(","), f[6]);
        }
        System.exit(failures > 0 ? 1 : 0);
    }

    static void runCase(Path dir, String name, String family, String[] checks, String issuingSerial, String rootSerial, String[] oids, String description) throws Exception {
        System.out.println("# case " + name + " (" + family + "): " + description);
        if (family.equals("scep")) {
            for (String check : checks) result("SKIP", name, check, "a SCEP answer is CMS, which this validator does not read; the OpenSSL validators check it");
            return;
        }
        if (provider != null && !family.equals("composite") && !family.equals("classical")) {
            for (String check : checks) result("SKIP", name, check, "the BouncyCastle run checks Composite ML-DSA and the controls; this case is the JDK run's");
            return;
        }
        List<String> missing = new ArrayList<>();
        for (String oid : oids) {
            if (!implemented(oid)) missing.add(oid);
        }
        for (String check : checks) {
            if (!missing.isEmpty() && !check.equals("parse")) {
                result("SKIP", name, check, (provider == null ? "Java " + Runtime.version().feature() : "the " + provider + " provider") + " implements no signature algorithm with OID " + String.join(", ", missing));
                continue;
            }
            try {
                switch (check) {
                    case "parse" -> parse(dir, name);
                    case "chain" -> chain(dir, name);
                    case "crl-signature" -> crlSignature(dir, name);
                    case "crl-lists-revoked" -> crlLists(dir, name, issuingSerial, rootSerial);
                    case "crl-check" -> crlCheck(dir, name);
                    case "ocsp-good" -> ocsp(dir, name, check, "leaf.pem", false);
                    case "ocsp-revoked" -> ocsp(dir, name, check, "revoked.pem", true);
                    case "p7b" -> p7b(dir, name);
                    case "kem-cert" -> kemCert(dir, name);
                    case "chain-strict" -> result("SKIP", name, check, "an OpenSSL option; PKIX validation is the chain check");
                    case "timestamp" -> result("SKIP", name, check, provider == null
                        ? "the JDK has no public API that verifies an RFC 3161 token" : "needs bcpkix, which this run does not load");
                    case "kem-key", "cms-decrypt", "delivered-key" -> result("SKIP", name, check, "the JDK has no CMS and no KEMRecipientInfo");
                    default -> result("SKIP", name, check, "not a check this validator knows");
                }
            } catch (Exception e) {
                result("FAIL", name, check, e.getClass().getSimpleName() + ": " + e.getMessage());
            }
        }
    }

    /** The ML-DSA names, tried after the object identifier itself. */
    static final Map<String, String> NAMES = Map.of(
        "2.16.840.1.101.3.4.3.17", "ML-DSA-44", "2.16.840.1.101.3.4.3.18", "ML-DSA-65", "2.16.840.1.101.3.4.3.19", "ML-DSA-87");

    /** Whether the provider in use (any JDK provider when none is named) has a Signature for this object identifier. */
    static boolean implemented(String oid) throws Exception {
        for (String candidate : new String[] { oid, "OID." + oid, NAMES.getOrDefault(oid, oid) }) {
            try {
                if (provider == null) Signature.getInstance(candidate);
                else Signature.getInstance(candidate, provider);
                return true;
            } catch (NoSuchAlgorithmException ignored) {
                // Try the next spelling.
            }
        }
        return false;
    }

    static CertPathValidator pkix() throws Exception {
        return provider == null ? CertPathValidator.getInstance("PKIX") : CertPathValidator.getInstance("PKIX", provider);
    }

    static void verify(X509CRL crl, X509Certificate issuer) throws Exception {
        if (provider == null) crl.verify(issuer.getPublicKey());
        else crl.verify(issuer.getPublicKey(), provider);
    }

    static X509Certificate cert(Path dir, String file) throws Exception {
        try (InputStream in = Files.newInputStream(dir.resolve(file))) {
            return (X509Certificate) factory.generateCertificate(in);
        }
    }

    static X509CRL crl(Path dir, String file) throws Exception {
        try (InputStream in = Files.newInputStream(dir.resolve(file))) {
            return (X509CRL) factory.generateCRL(in);
        }
    }

    static void parse(Path dir, String name) throws Exception {
        int n = 0;
        try (var files = Files.list(dir)) {
            for (Path p : files.sorted().toList()) {
                String file = p.getFileName().toString();
                if (file.endsWith(".crl.pem")) {
                    crl(dir, file);
                    n++;
                } else if (file.endsWith(".pem") && !file.endsWith(".key.pem")) {
                    cert(dir, file);
                    n++;
                }
            }
        }
        result("PASS", name, "parse", n + " certificates and CRLs parsed by CertificateFactory (structure only; no signature checked)");
    }

    /** PKIX validation of a path to root.pem, with the revocation checker given or with revocation off. */
    static void validate(Path dir, List<X509Certificate> path, PKIXRevocationChecker checker, Collection<?> crls) throws Exception {
        PKIXParameters params = new PKIXParameters(Set.of(new TrustAnchor(cert(dir, "root.pem"), null)));
        if (checker == null) {
            params.setRevocationEnabled(false);
        } else {
            params.setRevocationEnabled(true);
            params.addCertPathChecker(checker);
        }
        if (crls != null) params.addCertStore(CertStore.getInstance("Collection", new CollectionCertStoreParameters(crls)));
        if (provider != null) params.setSigProvider(provider);
        pkix().validate(factory.generateCertPath(path), params);
    }

    /** Whether validation fails because the certificate is revoked, and only then. */
    static boolean revoked(Path dir, List<X509Certificate> path, PKIXRevocationChecker checker, Collection<?> crls) throws Exception {
        try {
            validate(dir, path, checker, crls);
            return false;
        } catch (CertPathValidatorException e) {
            if (e.getReason() == CertPathValidatorException.BasicReason.REVOKED) return true;
            throw e;
        }
    }

    static void chain(Path dir, String name) throws Exception {
        X509Certificate issuing = cert(dir, "issuing.pem");
        List<String> done = new ArrayList<>();
        for (String file : new String[] { "leaf.pem", "ocsp-responder.pem", "tsa.pem", "kem.pem", "held.pem" }) {
            if (!Files.exists(dir.resolve(file))) continue;
            validate(dir, List.of(cert(dir, file), issuing), null, null);
            done.add(file);
        }
        result("PASS", name, "chain", "CertPathValidator PKIX to root.pem through issuing.pem: " + String.join(", ", done));
    }

    static void crlSignature(Path dir, String name) throws Exception {
        verify(crl(dir, "root.crl.pem"), cert(dir, "root.pem"));
        verify(crl(dir, "issuing.crl.pem"), cert(dir, "issuing.pem"));
        result("PASS", name, "crl-signature", "X509CRL.verify: root.crl.pem under root.pem, issuing.crl.pem under issuing.pem");
    }

    static void crlLists(Path dir, String name, String issuingSerial, String rootSerial) throws Exception {
        if (crl(dir, "issuing.crl.pem").getRevokedCertificate(new BigInteger(issuingSerial, 16)) == null)
            throw new IllegalStateException("issuing.crl.pem does not list " + issuingSerial);
        if (crl(dir, "root.crl.pem").getRevokedCertificate(new BigInteger(rootSerial, 16)) == null)
            throw new IllegalStateException("root.crl.pem does not list " + rootSerial);
        result("PASS", name, "crl-lists-revoked", "issuing.crl.pem lists " + issuingSerial + ", root.crl.pem lists " + rootSerial);
    }

    static PKIXRevocationChecker checker(PKIXRevocationChecker.Option... options) throws Exception {
        PKIXRevocationChecker checker = (PKIXRevocationChecker) pkix().getRevocationChecker();
        checker.setOptions(options.length == 0 ? Set.of() : EnumSet.copyOf(Arrays.asList(options)));
        return checker;
    }

    static void crlCheck(Path dir, String name) throws Exception {
        List<X509CRL> crls = List.of(crl(dir, "root.crl.pem"), crl(dir, "issuing.crl.pem"));
        X509Certificate issuing = cert(dir, "issuing.pem");
        validate(dir, List.of(cert(dir, "leaf.pem"), issuing),
            checker(PKIXRevocationChecker.Option.PREFER_CRLS, PKIXRevocationChecker.Option.NO_FALLBACK), crls);
        if (!revoked(dir, List.of(cert(dir, "revoked.pem"), issuing),
            checker(PKIXRevocationChecker.Option.PREFER_CRLS, PKIXRevocationChecker.Option.NO_FALLBACK), crls))
            throw new IllegalStateException("revoked.pem validates with the CRLs");
        if (!revoked(dir, List.of(cert(dir, "root-revoked.pem")),
            checker(PKIXRevocationChecker.Option.PREFER_CRLS, PKIXRevocationChecker.Option.NO_FALLBACK), crls))
            throw new IllegalStateException("root-revoked.pem validates with the CRLs");
        result("PASS", name, "crl-check", "PKIX with CRLs only: leaf.pem and issuing.pem not revoked; revoked.pem and root-revoked.pem REVOKED");
    }

    /** The response as a stapled OCSP response: the JDK checks its signature, the delegated responder and the status. */
    static void ocsp(Path dir, String name, String check, String file, boolean expectRevoked) throws Exception {
        X509Certificate subject = cert(dir, file);
        byte[] response = Files.readAllBytes(dir.resolve(check + ".resp.der"));
        PKIXRevocationChecker checker = checker(PKIXRevocationChecker.Option.ONLY_END_ENTITY, PKIXRevocationChecker.Option.NO_FALLBACK);
        checker.setOcspResponses(Map.of(subject, response));
        List<X509Certificate> path = List.of(subject, cert(dir, "issuing.pem"));
        if (expectRevoked) {
            if (!revoked(dir, path, checker, null)) throw new IllegalStateException(file + " validates with " + check + ".resp.der");
            result("PASS", name, check, "PKIX with " + check + ".resp.der as the OCSP response: REVOKED");
        } else {
            validate(dir, path, checker, null);
            result("PASS", name, check, "PKIX with " + check + ".resp.der as the OCSP response: signature, delegated responder, good");
        }
    }

    static void p7b(Path dir, String name) throws Exception {
        Collection<? extends Certificate> bundle;
        try (InputStream in = new ByteArrayInputStream(Files.readAllBytes(dir.resolve("chain.p7b")))) {
            bundle = factory.generateCertificates(in);
        }
        if (bundle.size() != 3) throw new IllegalStateException("chain.p7b carries " + bundle.size() + " certificates, not 3");
        for (String file : new String[] { "leaf.pem", "issuing.pem", "root.pem" }) {
            if (!bundle.contains(cert(dir, file))) throw new IllegalStateException("chain.p7b does not carry " + file);
        }
        result("PASS", name, "p7b", "CertificateFactory reads chain.p7b: leaf.pem, issuing.pem and root.pem");
    }

    static void kemCert(Path dir, String name) throws Exception {
        X509Certificate kem = cert(dir, "kem.pem");
        String algorithm = kem.getPublicKey().getAlgorithm();
        if (!algorithm.startsWith("ML-KEM")) throw new IllegalStateException("kem.pem's key reads as " + algorithm + ", not ML-KEM");
        boolean[] usage = kem.getKeyUsage();
        if (usage == null) throw new IllegalStateException("kem.pem has no key usage");
        for (int i = 0; i < usage.length; i++) {
            if (usage[i] != (i == 2)) throw new IllegalStateException("kem.pem's key usage is " + Arrays.toString(usage) + ", not keyEncipherment alone");
        }
        result("PASS", name, "kem-cert", "kem.pem: " + algorithm + " public key (" + kem.getPublicKey().getClass().getSimpleName() + "), key usage keyEncipherment only");
    }
}
