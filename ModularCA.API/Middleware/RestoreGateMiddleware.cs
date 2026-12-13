using ModularCA.Core.Services;

namespace ModularCA.API.Middleware;

/// <summary>
/// Puts every request through the node's <see cref="NodeRestoreGate"/>: while a restore started
/// from this node's console runs, or after it changed the instance, a request outside the exempt
/// set (<see cref="NodeRestoreGate.Route"/>) is answered by the gate (503, or OCSP's
/// <c>tryLater</c>) and goes no further; while the node serves, each request holds a ticket for
/// as long as it runs, so a restore that begins waits for it. Placed before anything that reads
/// the database for a request.
/// </summary>
public sealed class RestoreGateMiddleware(RequestDelegate next, NodeRestoreGate gate)
{
    /// <summary>Admits, counts or refuses the request.</summary>
    /// <param name="context">The request.</param>
    public async Task InvokeAsync(HttpContext context)
    {
        var route = NodeRestoreGate.Route(context.Request.Method, context.Request.Path.Value, gate.State);
        if (route == RestoreGateRoute.Pass)
        {
            await next(context);
            return;
        }
        if (route == RestoreGateRoute.PassCounted && gate.TryEnterWork() is { } ticket)
        {
            using (ticket)
                await next(context);
            return;
        }

        // Refused, or the gate closed between the route and the ticket.
        var answer = NodeRestoreGate.Answer(context.Request.Path.Value, gate.State);
        context.Response.StatusCode = answer.Status;
        context.Response.ContentType = answer.ContentType;
        context.Response.Headers.RetryAfter = answer.RetryAfterSeconds;
        context.Response.Headers.CacheControl = "no-store";
        await context.Response.Body.WriteAsync(answer.Body, context.RequestAborted);
    }
}
