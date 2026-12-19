using ModularCA.Shared.Models.Crl;

namespace ModularCA.Shared.Interfaces
{
    /// <summary>
    /// Manages CRL generation configuration including schedules, intervals, and delta CRL settings.
    /// </summary>
    public interface ICrlConfigurationService
    {
        /// <summary>
        /// Returns the CRL configuration for a specific CA certificate.
        /// Replaces the legacy parameterless overload which returned an arbitrary first row
        /// and silently broke multi-CA deployments.
        /// </summary>
        Task<CrlConfigurationDto> GetByCaAsync(Guid caCertificateId);

        /// <summary>
        /// Updates an existing CRL configuration.
        /// </summary>
        Task UpdateAsync(UpdateCrlConfigurationRequest request);

        /// <summary>
        /// Returns all CRL configurations.
        /// </summary>
        Task<IEnumerable<CrlConfigurationDto>> GetAllAsync();

        /// <summary>
        /// Gets a CRL configuration by its ID.
        /// </summary>
        Task<CrlConfigurationDto> GetByIdAsync(Guid id);

        /// <summary>
        /// Creates a new CRL configuration from the given request; refused when the CA certificate
        /// already has a schedule of that kind (one full, at most one delta).
        /// </summary>
        Task<CrlConfigurationDto> CreateAsync(CreateCrlConfigurationRequest request);

        /// <summary>
        /// Enables or disables a CRL configuration by ID.
        /// </summary>
        Task SetEnabledAsync(Guid id, bool enabled);

        /// <summary>
        /// Deletes a CRL configuration by ID; refused while CRLs published under it exist.
        /// </summary>
        Task DeleteAsync(Guid id);

        /// <summary>
        /// The current full CRL of every X.509 CA in <paramref name="caIds"/> (every CA when null),
        /// with the schedule that signs it, that schedule's last run, the current delta CRL and the
        /// distribution point address: one row per CA, and one more for each earlier key of a CA
        /// that still publishes CRLs after a re-key. Read from the stored rows; nothing is signed.
        /// The last run's error text is a server message: it is filled in only for a CA
        /// <paramref name="mayReadRunError"/> admits (a caller who manages it), and left null for
        /// every CA when that is null; the result is given either way.
        /// </summary>
        /// <param name="caIds">The CAs to list; null for every CA.</param>
        /// <param name="mayReadRunError">Whether the caller may read the last run's error of a CA, by its id.</param>
        Task<List<CaCrlStatusDto>> GetCurrentAsync(IReadOnlyCollection<Guid>? caIds, Func<Guid, bool>? mayReadRunError = null);
    }

}
