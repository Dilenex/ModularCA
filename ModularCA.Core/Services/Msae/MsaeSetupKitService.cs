using System.IO.Compression;
using System.Text;
using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services.Hostnames;
using ModularCA.Core.Services.Msae.Kerberos;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Services.Msae;

/// <summary>
/// Builds the zip a customer's domain administrator needs to point a forest at one CA: the
/// service-account script, the Group Policy push, the root at the top of the CA's chain, a client
/// self-check, and a readme with the two rules that are not obvious.
/// </summary>
/// <remarks>
/// Everything in the kit derives from the binding and the CA; nothing needs a round trip to a
/// client. The policy id Windows records for a policy server is the CA's own id, and the friendly
/// name is the one the policy service advertises, so the Group Policy entry the script writes is
/// exactly what a hand registration would have produced. No secret is in the kit: the account
/// password, when ModularCA generated one, was shown once at import and is not stored. The root
/// file is the self-signed certificate the CA's chain ends in, never the CA's own certificate
/// when that is an intermediate (<see cref="TrustAnchorAsync"/>).
/// </remarks>
public sealed class MsaeSetupKitService(ModularCADbContext db, SystemConfig config, IPublicNameResolver names)
{
    /// <summary>One file in the kit.</summary>
    public sealed record KitFile(string Name, string Content);

    /// <summary>
    /// What the kit says about the root members must trust: the root's file name, PEM, subject and
    /// SHA-256 fingerprint, and whether it is the CA's own certificate, when its chain was
    /// verified; else <paramref name="Problem"/>, why no root file is in the kit.
    /// </summary>
    private sealed record TrustAnchor(string? FileName, string? Pem, string? RootName, string? Fingerprint, bool IsCaItself, string? Problem)
    {
        /// <summary>No root file, for the reason <paramref name="problem"/> gives.</summary>
        public static TrustAnchor Missing(string problem) => new(null, null, null, null, false, problem);
    }

    /// <summary>The kit for <paramref name="realmId"/> against <paramref name="caId"/>, or null when either is missing or they belong to different spaces.</summary>
    public async Task<byte[]?> BuildAsync(Guid caId, Guid realmId, CancellationToken cancellation = default)
    {
        var files = await FilesAsync(caId, realmId, cancellation);
        if (files == null) return null;
        using var stream = new MemoryStream();
        using (var zip = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var file in files)
            {
                var entry = zip.CreateEntry(file.Name, CompressionLevel.Optimal);
                using var writer = new StreamWriter(entry.Open(), new UTF8Encoding(false));
                writer.Write(file.Content);
            }
        }
        return stream.ToArray();
    }

    /// <summary>The kit's files, unzipped. Null when the CA or realm is missing or they belong to different spaces.</summary>
    public async Task<IReadOnlyList<KitFile>?> FilesAsync(Guid caId, Guid realmId, CancellationToken cancellation = default)
    {
        var ca = await db.CertificateAuthorities.AsNoTracking().Include(c => c.Certificate).Include(c => c.Space)
            .FirstOrDefaultAsync(c => c.Id == caId, cancellation);
        var realm = await db.KerberosRealms.AsNoTracking().FirstOrDefaultAsync(r => r.Id == realmId, cancellation);
        if (ca == null || realm == null || realm.SpaceId != ca.SpaceId) return null;
        var label = CaLabelRules.RequiredLabel(ca);

        // The name in the kit is the one the forest issues tickets for, taken from the binding's
        // service principal, when it is a name this service is known by; otherwise the public
        // domain, and the readiness check says why.
        var known = names.Resolve(PublicNameResolver.HostFromServicePrincipal(realm.ServicePrincipal));
        var host = known ?? config.Https.PublicDomain;
        var baseUrl = names.BaseUrl(known);
        var cepUrl = $"{baseUrl}/msae/{label}/cep";
        var policyId = $"{{{ca.Id.ToString().ToUpperInvariant()}}}";
        var friendlyName = $"{ca.Name} (ModularCA)";
        var spaceName = ca.Space?.Name ?? "space";

        var anchor = await TrustAnchorAsync(ca, label, cancellation);
        var files = new List<KitFile>
        {
            new("README.md", Readme(label, realm.Realm, realm.DnsDomain, cepUrl, policyId, host, TrustStep(ca, anchor))),
            new("1-ad-service-account.ps1", KerberosRealmService.SetupScript(realm, spaceName, cepUrl, null, null)),
            new("2-gpo-policy-server.ps1", GpoScript(cepUrl, policyId, friendlyName, realm.DnsDomain)),
            new("3-client-check.ps1", ClientCheck(baseUrl, label, ca.Name, host)),
        };
        if (anchor.FileName != null && anchor.Pem != null)
            files.Add(new(anchor.FileName, anchor.Pem));
        return files;
    }

    /// <summary>
    /// The root members must trust for <paramref name="ca"/>: its own certificate when that is
    /// self-signed, else the certificate its chain ends in, found by following the issuer links
    /// (<see cref="IssuerChainResolver.ResolveIssuerPathAsync"/>). Every link must be signed by the
    /// next and the top must be self-signed; otherwise no root is returned and
    /// <see cref="TrustAnchor.Problem"/> says why, so an intermediate is never shipped as a root.
    /// The file is named after the root's CA label, <paramref name="label"/> for a root CA, or
    /// after the root's common name when no CA of this instance owns it.
    /// </summary>
    private async Task<TrustAnchor> TrustAnchorAsync(CertificateAuthorityEntity ca, string label, CancellationToken cancellation)
    {
        if (ca.Certificate == null || string.IsNullOrWhiteSpace(ca.Certificate.Pem))
            return TrustAnchor.Missing($"{ca.Name} has no certificate stored on this server");

        var rows = new List<CertificateEntity> { ca.Certificate };
        rows.AddRange(await IssuerChainResolver.ResolveIssuerPathAsync(db, ca.Certificate));
        var certificates = new List<Org.BouncyCastle.X509.X509Certificate>();
        foreach (var row in rows)
        {
            try { certificates.Add(CertificateUtil.ParseFromPem(row.Pem)); }
            catch { return TrustAnchor.Missing($"the stored certificate {row.SubjectDN} cannot be read"); }
        }
        for (var i = 0; i < certificates.Count - 1; i++)
        {
            if (!CertificateUtil.IsSignedBy(certificates[i], certificates[i + 1]))
                return TrustAnchor.Missing($"the certificate stored as the issuer of {rows[i].SubjectDN} did not sign it");
        }
        var top = certificates[^1];
        if (!CertificateUtil.IsSelfSigned(top))
            return TrustAnchor.Missing($"the certificate that issued {rows[^1].SubjectDN} ({rows[^1].Issuer}) is not stored on this server");

        var rootRow = rows[^1];
        string? rootLabel = rows.Count == 1 ? label : null;
        if (rootLabel == null && IssuerChainResolver.OwnerOf(db, rootRow.CertificateId) is { } owner)
            rootLabel = await db.CertificateAuthorities.AsNoTracking()
                .Where(c => c.Id == owner.CaId).Select(c => c.Label).FirstOrDefaultAsync(cancellation);
        var stem = !string.IsNullOrWhiteSpace(rootLabel) ? rootLabel : FileStem(top);
        return new($"{stem}-root.cer", rootRow.Pem.Trim() + "\n", rootRow.SubjectDN, CertificateUtil.Sha256Fingerprint(top), rows.Count == 1, null);
    }

    /// <summary>A file name stem from the root's common name, for a root no CA of this instance owns.</summary>
    private static string FileStem(Org.BouncyCastle.X509.X509Certificate root)
    {
        var cn = root.SubjectDN.GetValueList(Org.BouncyCastle.Asn1.X509.X509Name.CN).OfType<string>().FirstOrDefault() ?? "";
        var stem = new string(cn.Select(ch => char.IsAsciiLetterOrDigit(ch) || ch is '.' or '_' ? char.ToLowerInvariant(ch) : '-').ToArray());
        stem = string.Join('-', stem.Split('-', StringSplitOptions.RemoveEmptyEntries));
        return stem.Length == 0 ? "ca" : stem;
    }

    /// <summary>The readme's third step: which root members must trust, or why the kit carries none and what to do.</summary>
    private static string TrustStep(CertificateAuthorityEntity ca, TrustAnchor anchor)
    {
        if (anchor.FileName == null)
        {
            var missing = $"""
                3. No root certificate is in this kit: {anchor.Problem}. Members must trust the root
                   CA at the top of {ca.Name}'s chain. Have the CA's administrator store that root's
                   certificate on this server and download the kit again, or publish the root you
                   already hold through the same GPO (Public Key Policies, Trusted Root Certification
                   Authorities).
                """;
            return string.IsNullOrWhiteSpace(ca.Certificate?.Pem) ? missing
                : missing + $" Do not publish {ca.Name}'s own certificate there in its place: it is not a root.";
        }
        var step = $"""
            3. `{anchor.FileName}` is the root CA certificate ({anchor.RootName}) and must be trusted by
               every member. Either publish it through the same GPO (Public Key Policies, Trusted Root
               Certification Authorities) or import it by hand. Before you do, compare its SHA-256
               fingerprint with the one the CA's administrator gave you: {anchor.Fingerprint}
            """;
        if (anchor.IsCaItself)
            return step;
        return step + "\n\n" + $"""
               {ca.Name} is an intermediate CA under that root. Its certificate need not be installed:
               every enrollment answer carries the chain, and Windows files the intermediate under
               Intermediate Certification Authorities itself.
            """;
    }

    private static string Readme(string label, string realm, string dnsDomain, string cepUrl, string policyId, string host, string trustStep) => $"""
        # Windows autoenrollment from {label}, forest {realm}

        Run these in order. Each script says what it needs at the top.

        1. `1-ad-service-account.ps1` on a domain controller or any machine with the ActiveDirectory
           module, as a domain administrator. Creates the service account that holds the enrollment
           name and restricts it to AES. If ModularCA generated the account password, paste it when
           asked; it was shown once at import and is not in this kit.
        2. `2-gpo-policy-server.ps1` as a domain administrator with the Group Policy tools. Writes the
           policy server and autoenrollment settings into a Group Policy object (the Default Domain
           Policy unless you pass -GpoName). Members pick it up at their next refresh.
        {trustStep}
        4. `3-client-check.ps1` on one member, run as SYSTEM (for machine certificates) after a policy
           refresh. It shows what the CA thinks of the machine's ticket and pulses autoenrollment.

        Values the scripts carry:

        - Policy server URL: {cepUrl}
        - Policy id: {policyId}
        - Authentication: Windows integrated (Kerberos)

        Two rules that are not obvious:

        - Members must resolve `{host}` as a canonical name, an A record, never a CNAME or a
          hosts-file line that lists another name first. Windows canonicalises the name before it
          asks for a ticket; an alias makes it ask for the wrong name and fall back to NTLM, which
          the CA refuses.
        - Machine certificates are requested under the machine account. A test run from an ordinary
          admin window enrolls as that user; use `psexec -s` or a scheduled task as SYSTEM to test
          what Group Policy will do.

        Every accepted or refused request appears on the CA's audit page under MSAE, with the reason.
        """.Replace("\r\n", "\n");

    private static string GpoScript(string cepUrl, string policyId, string friendlyName, string dnsDomain) => $$"""
        <#
        .SYNOPSIS
          Point this domain's members at the ModularCA policy server and turn on autoenrollment.

        .DESCRIPTION
          Writes the same registry values a hand registration records, into a Group Policy object,
          so every member enrolls with no command run on it. Run as a domain administrator on a
          machine with the Group Policy management tools (RSAT); the script installs them if missing.

            .\2-gpo-policy-server.ps1                       # Default Domain Policy
            .\2-gpo-policy-server.ps1 -GpoName 'ModularCA'  # a GPO you created and linked
        #>
        [CmdletBinding()]
        param(
          [string]$GpoName = 'Default Domain Policy',
          [string]$Domain = '{{dnsDomain}}'
        )
        $ErrorActionPreference = 'Stop'

        $CepUrl       = '{{cepUrl}}'
        $PolicyId     = '{{policyId}}'
        $FriendlyName = '{{friendlyName}}'

        if (-not (Get-Module -ListAvailable GroupPolicy)) {
          Write-Host '==> Installing RSAT: Group Policy Management Tools'
          Add-WindowsCapability -Online -Name 'Rsat.GroupPolicy.Management.Tools~~~~0.0.1.0' | Out-Null
        }
        Import-Module GroupPolicy

        # One key per policy server under the Policies hive; the name only has to be unique.
        $serverKey = "HKLM\SOFTWARE\Policies\Microsoft\Cryptography\PolicyServers\$PolicyId"
        # Flags: 0x01 set by Group Policy, 0x10 autoenrollment enabled, 0x20 no strong validation of the policy server's TLS chain.
        $flags = 0x31
        Write-Host "==> $GpoName : policy server $CepUrl (Kerberos, autoenrollment on)"
        Set-GPRegistryValue -Name $GpoName -Domain $Domain -Key $serverKey -ValueName URL          -Type String -Value $CepUrl | Out-Null
        Set-GPRegistryValue -Name $GpoName -Domain $Domain -Key $serverKey -ValueName PolicyID     -Type String -Value $PolicyId | Out-Null
        Set-GPRegistryValue -Name $GpoName -Domain $Domain -Key $serverKey -ValueName FriendlyName -Type String -Value $FriendlyName | Out-Null
        Set-GPRegistryValue -Name $GpoName -Domain $Domain -Key $serverKey -ValueName Flags        -Type DWord  -Value $flags | Out-Null
        Set-GPRegistryValue -Name $GpoName -Domain $Domain -Key $serverKey -ValueName AuthFlags    -Type DWord  -Value 2 | Out-Null   # 2 = Kerberos
        Set-GPRegistryValue -Name $GpoName -Domain $Domain -Key $serverKey -ValueName Cost         -Type DWord  -Value 1 | Out-Null
        Set-GPRegistryValue -Name $GpoName -Domain $Domain -Key 'HKLM\SOFTWARE\Policies\Microsoft\Cryptography\PolicyServers' -ValueName Flags -Type DWord -Value 0 | Out-Null

        Write-Host '==> Autoenrollment: enabled, renew expired, update pending, update templates'
        # AEPolicy bits: 1 renew and update expired, 2 update pending, 4 update templates.
        Set-GPRegistryValue -Name $GpoName -Domain $Domain -Key 'HKLM\SOFTWARE\Policies\Microsoft\Cryptography\AutoEnrollment' -ValueName AEPolicy -Type DWord -Value 7 | Out-Null
        Set-GPRegistryValue -Name $GpoName -Domain $Domain -Key 'HKLM\SOFTWARE\Policies\Microsoft\Cryptography\AutoEnrollment' -ValueName OfflineExpirationPercent -Type DWord -Value 10 | Out-Null
        Set-GPRegistryValue -Name $GpoName -Domain $Domain -Key 'HKLM\SOFTWARE\Policies\Microsoft\Cryptography\AutoEnrollment' -ValueName OfflineExpirationStoreNames -Type MultiString -Value @('MY') | Out-Null

        Get-GPRegistryValue -Name $GpoName -Domain $Domain -Key $serverKey | Format-Table ValueName, Value -AutoSize
        Write-Host 'Done. On a member: gpupdate /force; certutil -pulse; then check Cert:\LocalMachine\My.'
        Write-Host 'The CA root must be trusted on members as well: Public Key Policies > Trusted Root Certification Authorities in the same GPO.'
        """.Replace("\r\n", "\n");

    private static string ClientCheck(string baseUrl, string label, string caName, string host) => $$"""
        <#
        .SYNOPSIS
          What the CA thinks of this machine's Kerberos ticket, then one autoenrollment pulse.

        .DESCRIPTION
          Run as SYSTEM to test machine enrollment (psexec -s, or a scheduled task), after
          gpupdate /force. Prints the accepted principal or the CA's refusal with its reason, then
          pulses autoenrollment and lists certificates from the CA in the machine store.
        #>
        $ErrorActionPreference = 'Continue'
        "identity: " + [Security.Principal.WindowsIdentity]::GetCurrent().Name
        "resolves {{host}} as: " + (try { ([Net.Dns]::GetHostEntry('{{host}}')).HostName } catch { 'unresolvable' })
        "ticket for HTTP/{{host}}:"
        klist get "HTTP/{{host}}" 2>&1 | Select-String 'Server:|Cached|error|failed' | ForEach-Object { '  ' + $_.Line.Trim() }
        "whoami at the CA:"
        try {
          $b = New-Object -ComObject WinHttp.WinHttpRequest.5.1
          $b.SetAutoLogonPolicy(0)
          $b.Open('GET', '{{baseUrl}}/msae/{{label}}/whoami', $false); $b.Send()
          "  " + $b.Status + " " + $b.ResponseText
        } catch { "  error: " + $_.Exception.Message }
        "autoenrollment pulse:"
        certutil -pulse | Select-Object -Last 1
        Start-Sleep -Seconds 20
        "certificates issued by {{caName}} in the machine store:"
        Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Issuer -like '*{{caName}}*' } | ForEach-Object {
          $tpl = ($_.Extensions | Where-Object { $_.Oid.Value -eq '1.3.6.1.4.1.311.21.7' })
          "  {0}  {1:yyyy-MM-dd HH:mm} -> {2:yyyy-MM-dd HH:mm}  {3}  {4}" -f $_.Thumbprint.Substring(0,8), $_.NotBefore, $_.NotAfter, $_.Subject, $(if ($tpl) { ($tpl.Format($false) -replace ',.*','') } else { '' })
        }
        """.Replace("\r\n", "\n");
}
