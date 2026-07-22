using IoFtpBnc.Core;
using IoFtpBnc.Server;

var builder = WebApplication.CreateBuilder(args);
builder.Configuration.AddJsonFile("appsettings.Local.json", optional: true, reloadOnChange: true);
builder.Services.Configure<BouncerOptions>(builder.Configuration.GetSection(BouncerOptions.SectionName));
builder.Services.AddSingleton<SessionRegistry>();
builder.Services.AddHostedService<BouncerWorker>();

var app = builder.Build();
app.UseDefaultFiles();
app.UseStaticFiles();
app.MapGet("/health", () => Results.Ok(new { status = "healthy", time = DateTimeOffset.UtcNow }));
app.MapGet("/api/sessions", (SessionRegistry sessions) => Results.Ok(sessions.Snapshot()));
app.MapGet("/api/metrics", (SessionRegistry sessions) => Results.Ok(sessions.Metrics()));
app.MapGet("/api/config", (Microsoft.Extensions.Options.IOptions<BouncerOptions> options) =>
{
    var value = options.Value;
    return Results.Ok(new
    {
        listen = $"{value.ListenAddress}:{value.ListenPort}",
        upstream = $"{value.UpstreamHost}:{value.UpstreamPort}",
        advertisedAddress = value.AdvertisedAddress,
        passivePorts = $"{value.PassivePortStart}-{value.PassivePortEnd}",
        explicitFtpsConfigured = !string.IsNullOrWhiteSpace(value.CertificatePath)
    });
});
app.Run();
