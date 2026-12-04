namespace ModularCA.Core.Services.Ocsp;

/// <summary>The size limits of an OCSP request, shared by every route that takes one.</summary>
public static class OcspRequestLimits
{
    /// <summary>
    /// The largest OCSP request body accepted over POST: 128 kB. An unsigned request is under
    /// 1 kB. A signed one carries the requester's certificate and signature, which with ML-DSA
    /// is about 9 kB and with SLH-DSA reaches about 100 kB (the largest set signs with about
    /// 50 kB, in the request and again in the certificate). It stays under the 256 kB cap on
    /// plain HTTP bodies.
    /// </summary>
    public const int MaxPostBytes = 128 * 1024;
}
