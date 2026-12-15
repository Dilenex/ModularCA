using System.Net;
using System.Net.Http.Headers;
using System.Reflection;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.ApplicationModels;
using Microsoft.AspNetCore.Mvc.ApplicationParts;
using Microsoft.AspNetCore.Mvc.Controllers;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Net.Http.Headers;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// The software-update upload streams its multipart body itself. Through the real MVC pipeline an
/// action that takes any parameter has the form read first, which leaves the action nothing; a
/// direct call to the controller never shows that. These tests send a multipart request over HTTP
/// to an action shaped like the upload, with and without the API's <c>DisableFormValueModelBindingAttribute</c>,
/// and pin that the upload action carries it.
/// </summary>
public sealed class StreamedUploadPipelineTests
{
    /// <summary>Actions that stream a multipart body as the update upload does.</summary>
    [ApiController]
    [Route("probe")]
    public sealed class ProbeController : ControllerBase
    {
        /// <summary>Streams the body; the host gives this action the API's filter.</summary>
        [HttpPost("guarded")]
        public Task<IActionResult> Guarded(CancellationToken cancellationToken) => Read(cancellationToken);

        /// <summary>Streams the body with MVC's defaults.</summary>
        [HttpPost("unguarded")]
        public Task<IActionResult> Unguarded(CancellationToken cancellationToken) => Read(cancellationToken);

        private async Task<IActionResult> Read(CancellationToken cancellationToken)
        {
            var boundary = HeaderUtilities.RemoveQuotes(Microsoft.Net.Http.Headers.MediaTypeHeaderValue.Parse(Request.ContentType).Boundary).Value!;
            long total = 0;
            try
            {
                var reader = new MultipartReader(boundary, Request.Body);
                var buffer = new byte[81920];
                while (await reader.ReadNextSectionAsync(cancellationToken) is { } section)
                {
                    int read;
                    while ((read = await section.Body.ReadAsync(buffer, cancellationToken)) > 0)
                        total += read;
                }
            }
            catch (IOException)
            {
                return StatusCode(400, "consumed");
            }
            return Ok(total.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
    }

    private sealed class ProbeOnly : ControllerFeatureProvider
    {
        protected override bool IsController(TypeInfo typeInfo) => typeInfo.AsType() == typeof(ProbeController);
    }

    private const string FilterName = "ModularCA.API.Filters.DisableFormValueModelBindingAttribute";

    private static Type Filter() => ApiAssembly.Instance.GetType(FilterName, throwOnError: true)!;

    /// <summary>Puts the API's filter on the guarded action; the test project does not reference the API at compile time.</summary>
    private sealed class GuardConvention : IActionModelConvention
    {
        public void Apply(ActionModel action)
        {
            if (action.ActionName == nameof(ProbeController.Guarded))
                action.Filters.Add((IFilterMetadata)Activator.CreateInstance(Filter())!);
        }
    }

    private static async Task<(WebApplication App, Uri Address)> StartAsync()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Production" });
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Services.AddControllers(options => options.Conventions.Add(new GuardConvention())).ConfigureApplicationPartManager(parts =>
        {
            parts.ApplicationParts.Clear();
            parts.ApplicationParts.Add(new AssemblyPart(typeof(ProbeController).Assembly));
            parts.FeatureProviders.Clear();
            parts.FeatureProviders.Add(new ProbeOnly());
        });
        var app = builder.Build();
        app.MapControllers();
        await app.StartAsync();
        var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
        return (app, new Uri(address));
    }

    private static MultipartFormDataContent Package(int bytes)
    {
        var file = new ByteArrayContent(new byte[bytes]);
        file.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/gzip");
        return new MultipartFormDataContent { { file, "package", "modularca-1.2.0-linux-x64.tar.gz" } };
    }

    [Fact]
    public async Task With_form_binding_off_the_action_streams_the_whole_body()
    {
        var (app, address) = await StartAsync();
        try
        {
            using var client = new HttpClient { BaseAddress = address };
            using var response = await client.PostAsync("/probe/guarded", Package(300_000));
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal("300000", await response.Content.ReadAsStringAsync());
        }
        finally
        {
            await app.StopAsync();
            await app.DisposeAsync();
        }
    }

    [Fact]
    public async Task With_mvc_s_defaults_the_form_is_read_before_the_action()
    {
        var (app, address) = await StartAsync();
        try
        {
            using var client = new HttpClient { BaseAddress = address };
            using var response = await client.PostAsync("/probe/unguarded", Package(300_000));
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        }
        finally
        {
            await app.StopAsync();
            await app.DisposeAsync();
        }
    }

    [Fact]
    public void The_update_upload_turns_form_binding_off()
    {
        var upload = ApiAssembly.Instance.GetType("ModularCA.API.Controllers.v1.Admin.AdminUpdateController", throwOnError: true)!.GetMethod("Upload")!;
        Assert.Contains(upload.GetCustomAttributes(true), a => a.GetType() == Filter());
    }
}
