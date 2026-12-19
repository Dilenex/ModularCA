using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.OpenApi;
using ModularCA.API.Json;
using ModularCA.API.Startup;
using Swashbuckle.AspNetCore.Swagger;

// Usage: ModularCA.OpenApiExport <output file>
if (args.Length != 1)
{
    Console.Error.WriteLine("usage: ModularCA.OpenApiExport <output file>");
    return 2;
}

var services = new ServiceCollection();
services.AddLogging();
services.AddSingleton<IWebHostEnvironment>(new ExportHost());
// The host's JSON options, so the schemas say what goes over the wire (enums as their names).
services.AddControllers()
    .AddApplicationPart(typeof(ApiSwagger).Assembly)
    .AddJsonOptions(options => ApiJsonOptions.Apply(options.JsonSerializerOptions));
services.AddSwaggerGen(ApiSwagger.Configure);

using var provider = services.BuildServiceProvider();
var document = provider.GetRequiredService<ISwaggerProvider>().GetSwagger("v1");

await using (var file = new StreamWriter(args[0], append: false, new System.Text.UTF8Encoding(false)))
{
    var writer = new OpenApiJsonWriter(file);
    document.SerializeAsV3(writer);
    await writer.FlushAsync();
}
return 0;

/// <summary>The host environment the generator asks for; no file is read from it.</summary>
internal sealed class ExportHost : IWebHostEnvironment
{
    /// <inheritdoc />
    public string WebRootPath { get; set; } = AppContext.BaseDirectory;
    /// <inheritdoc />
    public IFileProvider WebRootFileProvider { get; set; } = new NullFileProvider();
    /// <inheritdoc />
    public string ApplicationName { get; set; } = "ModularCA.API";
    /// <inheritdoc />
    public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    /// <inheritdoc />
    public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
    /// <inheritdoc />
    public string EnvironmentName { get; set; } = "Production";
}
