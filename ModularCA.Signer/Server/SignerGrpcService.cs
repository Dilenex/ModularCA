using Google.Protobuf;
using Grpc.AspNetCore.Server;
using Grpc.Core;
using Microsoft.Extensions.Logging;
using ModularCA.Shared.Signing;
using ModularCA.Signer.Identity;
using ModularCA.Signer.Wire;

namespace ModularCA.Signer.Server;

/// <summary>
/// The signer role's side of the wire: each operation reads its request, calls the
/// <see cref="ISigningService"/> the host registered (the in-process signer over the unlocked
/// keystore) and writes the result. A <see cref="SigningRefusedException"/> crosses as the
/// status <see cref="WireMapping.ToRpcException"/> describes, so the node's client rethrows the
/// same refusal; a malformed request is <see cref="StatusCode.InvalidArgument"/>; anything else
/// the signer throws after an allowed decision (a CMS envelope that does not open, a keystore
/// file that cannot be written) is <see cref="StatusCode.Internal"/> with the exception's type
/// and message, since the node is the only peer and needs the cause.
/// </summary>
public sealed class SignerGrpcService : Wire.Signer.SignerBase
{
    private readonly ISigningService _signer;
    private readonly ILogger<SignerGrpcService> _logger;
    private readonly ISignerEventJournal? _journal;
    private readonly SignerHsmStatus? _hsm;

    /// <summary>
    /// Creates the adapter over the signer the host registered, over its journal of keystore
    /// events when the host registered one (a signer in its own directory does), and with the
    /// HSM settings the host loaded when it registered them (the signer role does).
    /// </summary>
    public SignerGrpcService(ISigningService signer, ILogger<SignerGrpcService> logger, ISignerEventJournal? journal = null, SignerHsmStatus? hsm = null)
    {
        _signer = signer ?? throw new ArgumentNullException(nameof(signer));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _journal = journal;
        _hsm = hsm;
    }

    /// <inheritdoc />
    public override Task<SignResponse> Sign(SignRequest request, ServerCallContext context)
        => GuardAsync(async () =>
        {
            var signature = await _signer.SignAsync(
                WireMapping.FromWire(request.Key),
                SignatureAlgorithm.FromName(request.Algorithm),
                request.Data.ToByteArray(),
                ContextFrom(request.Context, context),
                context.CancellationToken);
            return new SignResponse { Signature = ByteString.CopyFrom(signature) };
        }, "Sign");

    /// <summary>
    /// Has the signer build and sign an SSH certificate from the request's fields. A request
    /// with no key reference or no context is <see cref="StatusCode.InvalidArgument"/>, as for
    /// every call; fields that make no certificate (an unknown type, a subject key that does not
    /// parse, a rule broken) reach the signer and come back as its refusal, audited there.
    /// </summary>
    public override Task<SignSshCertificateResponse> SignSshCertificate(SignSshCertificateRequest request, ServerCallContext context)
        => GuardAsync(async () =>
        {
            var certificate = await _signer.SignSshCertificateAsync(
                WireMapping.FromWire(request),
                ContextFrom(request.Context, context),
                context.CancellationToken);
            return new SignSshCertificateResponse { Certificate = ByteString.CopyFrom(certificate) };
        }, "SignSshCertificate");

    /// <inheritdoc />
    public override Task<DecryptResponse> Decrypt(DecryptRequest request, ServerCallContext context)
        => GuardAsync(async () =>
        {
            var content = await _signer.DecryptAsync(
                WireMapping.FromWire(request.Key),
                request.Enveloped.ToByteArray(),
                ContextFrom(request.Context, context),
                context.CancellationToken);
            return new DecryptResponse { Content = ByteString.CopyFrom(content) };
        }, "Decrypt");

    /// <inheritdoc />
    public override Task<GenerateKeyResponse> GenerateKey(GenerateKeyRequest request, ServerCallContext context)
        => GuardAsync(async () =>
        {
            var generated = await _signer.GenerateKeyAsync(
                WireMapping.FromWire(request.Spec),
                ContextFrom(request.Context, context),
                context.CancellationToken);
            return new GenerateKeyResponse
            {
                Key = WireMapping.ToWire(generated.Key),
                PublicKeyDer = ByteString.CopyFrom(generated.PublicKeyDer),
            };
        }, "GenerateKey");

    /// <inheritdoc />
    public override Task<CommitKeyResponse> CommitKey(CommitKeyRequest request, ServerCallContext context)
        => GuardAsync(async () =>
        {
            await _signer.CommitKeyAsync(
                WireMapping.FromWire(request.Key),
                WireMapping.ToGuid(request.CertificateId, "certificate_id"),
                ContextFrom(request.Context, context),
                context.CancellationToken);
            return new CommitKeyResponse();
        }, "CommitKey");

    /// <inheritdoc />
    public override Task<ImportKeyResponse> ImportKey(ImportKeyRequest request, ServerCallContext context)
        => GuardAsync(async () =>
        {
            var key = await _signer.ImportKeyAsync(
                WireMapping.FromWire(request.Material),
                ContextFrom(request.Context, context),
                context.CancellationToken);
            return new ImportKeyResponse { Key = WireMapping.ToWire(key) };
        }, "ImportKey");

    /// <inheritdoc />
    public override Task<ExportKeyResponse> ExportKey(ExportKeyRequest request, ServerCallContext context)
        => GuardAsync(async () =>
        {
            var wrapped = await _signer.ExportKeyAsync(
                WireMapping.FromWire(request.Key),
                WireMapping.FromWire(request.Wrap),
                ContextFrom(request.Context, context),
                context.CancellationToken);
            return new ExportKeyResponse { Wrapped = ByteString.CopyFrom(wrapped) };
        }, "ExportKey");

    /// <summary>
    /// Has the signer move the stored key on the row the request names off the RSA-OAEP wrap. A
    /// holder that is no table or a row id that is no GUID is <see cref="StatusCode.InvalidArgument"/>;
    /// everything else is the signer's decision, audited there. The answer is the outcome only.
    /// </summary>
    public override Task<RewrapStoredKeyResponse> RewrapStoredKey(RewrapStoredKeyRequest request, ServerCallContext context)
        => GuardAsync(async () =>
        {
            var outcome = await _signer.RewrapStoredKeyAsync(
                WireMapping.StoredKeyFromWire(request),
                ContextFrom(request.Context, context),
                context.CancellationToken);
            return new RewrapStoredKeyResponse { Outcome = outcome.ToString() };
        }, "RewrapStoredKey");

    /// <inheritdoc />
    public override Task<ListKeysResponse> ListKeys(ListKeysRequest request, ServerCallContext context)
        => GuardAsync(async () =>
        {
            var keys = await _signer.ListKeysAsync(ContextFrom(request.Context, context), context.CancellationToken);
            var response = new ListKeysResponse();
            foreach (var key in keys)
                response.Keys.Add(WireMapping.ToWire(key));
            return response;
        }, "ListKeys");

    /// <inheritdoc />
    public override Task<RetireKeyResponse> RetireKey(RetireKeyRequest request, ServerCallContext context)
        => GuardAsync(async () =>
        {
            await _signer.RetireKeyAsync(
                WireMapping.FromWire(request.Key),
                ContextFrom(request.Context, context),
                context.CancellationToken);
            return new RetireKeyResponse();
        }, "RetireKey");

    /// <summary>
    /// Has the signer make the staged new key of a CA its active key. A missing key reference or
    /// context is <see cref="StatusCode.InvalidArgument"/>; everything else is the signer's
    /// decision, audited and journaled there.
    /// </summary>
    public override Task<ActivateCaKeyResponse> ActivateCaKey(ActivateCaKeyRequest request, ServerCallContext context)
        => GuardAsync(async () =>
        {
            await _signer.ActivateCaKeyAsync(
                WireMapping.FromWire(request.Key),
                ContextFrom(request.Context, context),
                context.CancellationToken);
            return new ActivateCaKeyResponse();
        }, "ActivateCaKey");

    /// <summary>
    /// Has the signer designate the system signing CA's new active key as the system key. A
    /// missing key reference or context is <see cref="StatusCode.InvalidArgument"/>; everything
    /// else is the signer's decision, audited and journaled there.
    /// </summary>
    public override Task<DesignateSystemKeyResponse> DesignateSystemKey(DesignateSystemKeyRequest request, ServerCallContext context)
        => GuardAsync(async () =>
        {
            var outcome = await _signer.DesignateSystemKeyAsync(
                WireMapping.FromWire(request.Key),
                ContextFrom(request.Context, context),
                context.CancellationToken);
            return new DesignateSystemKeyResponse { Outcome = outcome.ToString() };
        }, "DesignateSystemKey");

    /// <inheritdoc />
    public override Task<WrapSecretResponse> WrapSecret(WrapSecretRequest request, ServerCallContext context)
        => GuardAsync(async () =>
        {
            var kind = WireMapping.ToSecretKind(request.Kind);
            var signingContext = ContextFrom(request.Context, context);
            var wrapped = request.Binding.Length == 0
                ? await _signer.WrapSecretAsync(kind, request.Secret.ToByteArray(), signingContext, context.CancellationToken)
                : await _signer.WrapBoundSecretAsync(kind, request.Binding, request.Secret.ToByteArray(), signingContext, context.CancellationToken);
            return new WrapSecretResponse { Wrapped = ByteString.CopyFrom(wrapped) };
        }, "WrapSecret");

    /// <inheritdoc />
    public override Task<UnwrapSecretResponse> UnwrapSecret(UnwrapSecretRequest request, ServerCallContext context)
        => GuardAsync(async () =>
        {
            var signingContext = ContextFrom(request.Context, context);
            var secret = request.Binding.Length == 0
                ? await _signer.UnwrapSecretAsync(request.Wrapped.ToByteArray(), signingContext, context.CancellationToken)
                : await _signer.UnwrapBoundSecretAsync(request.Wrapped.ToByteArray(), request.Binding, signingContext, context.CancellationToken);
            return new UnwrapSecretResponse { Secret = ByteString.CopyFrom(secret) };
        }, "UnwrapSecret");

    /// <summary>
    /// Has the signer seal the envelope the request carries again, under the current
    /// derivation. An empty binding is none. The answer is the envelope to keep and whether it
    /// is a new one; the secret is in neither message.
    /// </summary>
    public override Task<ResealSecretResponse> ResealSecret(ResealSecretRequest request, ServerCallContext context)
        => GuardAsync(async () =>
        {
            var resealed = await _signer.ResealSecretAsync(
                request.Wrapped.ToByteArray(),
                request.Binding.Length == 0 ? null : request.Binding,
                ContextFrom(request.Context, context),
                context.CancellationToken);
            return new ResealSecretResponse { Wrapped = ByteString.CopyFrom(resealed.Wrapped), Resealed = resealed.Resealed };
        }, "ResealSecret");

    /// <summary>
    /// The signer's own account of its state, with the HSM settings the host loaded at start
    /// (whether it is on, the module path, the slot, the key labels) so the node's console can
    /// show them. The PIN and the key ids are not in what the host registered and cannot be
    /// asked for.
    /// </summary>
    public override Task<HealthResponse> Health(HealthRequest request, ServerCallContext context)
        => GuardAsync(async () =>
        {
            var health = await _signer.HealthAsync(context.CancellationToken);
            return WireMapping.ToWire(_hsm == null ? health : health with { Hsm = _hsm });
        }, "Health");

    /// <summary>
    /// Hands the node the keystore events after the position it names, read from the signer's
    /// journal. Nothing is written, marked or removed: the call cannot change what the journal
    /// holds, so a node cannot make an event it has not recorded go away. A host with no journal
    /// (the signer in the shared layout, whose events the node replays from its own
    /// <c>logs/</c>) answers with no events.
    /// </summary>
    public override Task<ReadKeystoreEventsResponse> ReadKeystoreEvents(ReadKeystoreEventsRequest request, ServerCallContext context)
        => GuardAsync(async () =>
        {
            var response = new ReadKeystoreEventsResponse();
            if (_journal == null)
                return response;
            if (request.AfterLine < 0)
                throw new ArgumentException("after_line is negative.");
            var page = await _journal.ReadAfterAsync(request.AfterFile, request.AfterLine, request.MaxEvents, context.CancellationToken);
            foreach (var entry in page.Entries)
                response.Events.Add(new KeystoreEvent { File = entry.File, Line = entry.Line, Json = entry.Json });
            response.More = page.More;
            response.AnchorJson = page.Anchor ?? string.Empty;
            return response;
        }, "ReadKeystoreEvents");

    /// <summary>
    /// Appends a fact the node asserts to the signer's journal. A type the node may not assert,
    /// or a payload that is not that type's, comes back as the signer's refusal.
    /// </summary>
    public override Task<RecordFactResponse> RecordFact(RecordFactRequest request, ServerCallContext context)
        => GuardAsync(async () =>
        {
            if (request.Type > ushort.MaxValue)
                throw new ArgumentException("type is not a record type.");
            var seq = await _signer.RecordFactAsync((ushort)request.Type, request.Payload.ToByteArray(),
                ContextFrom(request.Context, context), context.CancellationToken);
            return new RecordFactResponse { Seq = seq };
        }, "RecordFact");

    /// <summary>Reports the journal's head and its room; <c>present</c> is false when the signer keeps none.</summary>
    public override Task<JournalInfoResponse> JournalInfo(JournalInfoRequest request, ServerCallContext context)
        => GuardAsync(async () => WireMapping.ToWire(await _signer.JournalInfoAsync(context.CancellationToken)), "JournalInfo");

    /// <summary>Lists the serials the last refused full CRL of a CA left out; <c>present</c> is false when no refusal stands.</summary>
    public override Task<JournalMissingRevocationsResponse> JournalMissingRevocations(JournalMissingRevocationsRequest request, ServerCallContext context)
        => GuardAsync(async () =>
        {
            if (!Guid.TryParse(request.CaId, out var caId))
                throw new ArgumentException("ca_id is not an identifier.");
            return WireMapping.ToWire(await _signer.JournalMissingRevocationsAsync(caId, context.CancellationToken));
        }, "JournalMissingRevocations");

    /// <summary>
    /// Reads a part of the revocations the journal holds for a CA: for the key <c>key_id</c>
    /// names, or the CA's current key when it is empty (as a node older than 0.4.7 asks);
    /// <c>present</c> is false when it holds none.
    /// </summary>
    public override Task<JournaledRevocationsResponse> JournaledRevocations(JournaledRevocationsRequest request, ServerCallContext context)
        => GuardAsync(async () =>
        {
            if (!Guid.TryParse(request.CaId, out var caId))
                throw new ArgumentException("ca_id is not an identifier.");
            return WireMapping.ToWire(string.IsNullOrEmpty(request.KeyId)
                ? await _signer.JournaledRevocationsAsync(caId, request.Skip, request.Take, context.CancellationToken)
                : await _signer.JournaledRevocationsOfKeyAsync(caId, request.KeyId, request.Skip, request.Take, context.CancellationToken));
        }, "JournaledRevocations");

    /// <summary>Reads a part of the certificate records the journal holds for a CA; <c>present</c> is false when the signer keeps no journal.</summary>
    public override Task<JournaledCertificatesResponse> JournaledCertificates(JournaledCertificatesRequest request, ServerCallContext context)
        => GuardAsync(async () =>
        {
            if (!Guid.TryParse(request.CaId, out var caId))
                throw new ArgumentException("ca_id is not an identifier.");
            return WireMapping.ToWire(await _signer.JournaledCertificatesAsync(caId, WireMapping.FromWire(request), context.CancellationToken));
        }, "JournaledCertificates");

    /// <summary>
    /// Reads the context off the wire and stamps it with the peer's identity: the SPKI pin of
    /// the client certificate on this call's connection, computed here from the certificate
    /// Kestrel admitted, never taken from the request. The wire has no field for it, so a node
    /// cannot name a peer it is not; the signer's audit then records who was on the connection
    /// for every decision. A call with no client certificate (which the listener does not
    /// admit) is stamped with nothing rather than refused here, since admission is the
    /// handshake's decision and the policy does not depend on the peer.
    /// </summary>
    private static Shared.Signing.SigningContext ContextFrom(Wire.SigningContext? wire, ServerCallContext call)
    {
        var context = WireMapping.FromWire(wire);
        var certificate = call.GetHttpContext().Connection.ClientCertificate;
        return certificate == null ? context : context with { PeerIdentity = SpkiPin.Compute(certificate) };
    }

    /// <summary>
    /// Runs one operation and maps what it throws to a status: a refusal to the refusal status,
    /// bad input to InvalidArgument, the caller's own cancellation to Cancelled, anything else
    /// to Internal with the cause named.
    /// </summary>
    private async Task<T> GuardAsync<T>(Func<Task<T>> operation, string name)
    {
        try
        {
            return await operation();
        }
        catch (SigningRefusedException refusal)
        {
            throw WireMapping.ToRpcException(refusal);
        }
        catch (ArgumentException ex)
        {
            throw new RpcException(new Status(StatusCode.InvalidArgument, ex.Message));
        }
        catch (OperationCanceledException)
        {
            throw new RpcException(new Status(StatusCode.Cancelled, "The call was cancelled."));
        }
        catch (RpcException)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Signer: {Operation} failed after the decision was taken.", name);
            throw new RpcException(new Status(StatusCode.Internal, $"{ex.GetType().Name}: {ex.Message}"));
        }
    }
}
