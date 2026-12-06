namespace ModularCA.Shared.Signing;

/// <summary>What <see cref="ISigningService.DesignateSystemKeyAsync"/> found and did.</summary>
public enum SystemKeyDesignationOutcome
{
    /// <summary>The designation was recorded and every keystore row carries the new key as its next pin; the signer's next start moves the files and the pin.</summary>
    Designated,
    /// <summary>Every keystore row already carried the new key as its next pin; nothing was written. The move waits for the signer's next start.</summary>
    AlreadyDesignated,
    /// <summary>The keystores are already pinned to the new key; the move is complete and nothing was written.</summary>
    AlreadyMoved,
}
