namespace ModularCA.Shared.Models.Config;

/// <summary>
/// Which key a form pre-selects and a request gets when it names none
/// (<c>CertPolicy.DefaultKeyFamily</c>, and <c>CA.DefaultKeyFamily</c> in bootstrap.yaml). It
/// decides a default and nothing else: no profile's allowed keys change, no existing CA or
/// certificate changes, and the console's Web TLS certificate and the SSH CAs stay classical.
/// </summary>
public enum DefaultKeyFamily
{
    /// <summary>The defaults of every version before 0.4.7: ECDSA P-384 for a new CA, the profile's first key for a certificate.</summary>
    Classical,

    /// <summary>ML-DSA-65 (<see cref="ModularCA.Shared.Utils.KeyFamilyDefaults.PostQuantumAlgorithm"/>) wherever a profile allows it.</summary>
    PostQuantum,
}
