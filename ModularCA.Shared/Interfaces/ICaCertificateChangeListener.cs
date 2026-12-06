namespace ModularCA.Shared.Interfaces;

/// <summary>
/// Told when the certificates a CA of this instance is known by change while the node runs: a
/// re-key activated (<c>docs/plans/ca-rekey-design.md</c>), a CA certificate renewed or
/// re-certified. A set built from those certificates at start (the mTLS trust anchors) is
/// refreshed so the change applies without a restart.
/// </summary>
public interface ICaCertificateChangeListener
{
    /// <summary>
    /// The CA certificates changed. Called after the change is committed; an implementation does
    /// not throw, keeps what it had when it cannot read the new state, and returns quickly.
    /// </summary>
    void CaCertificatesChanged();
}
