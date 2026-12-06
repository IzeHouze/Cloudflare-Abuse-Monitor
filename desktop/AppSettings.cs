using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
internal sealed class AppSettings
{
    static readonly string FilePath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CloudflareAbuseMonitor", "settings.json");
    public string ApiUrl { get; set; } = "";
    public string EncryptedApiKey { get; set; } = "";
    public string ClientCertificateThumbprint { get; set; } = "";
    public string ClientCertificateOrigin { get; set; } = "";
    public string SmtpHost { get; set; } = "";
    public int SmtpPort { get; set; } = 587;
    public string SmtpUsername { get; set; } = "";
    public string SmtpFrom { get; set; } = "";
    public string EncryptedSmtpPassword { get; set; } = "";
    public int Width { get; set; } = 1250;
    public int Height { get; set; } = 850;
    public bool Maximized { get; set; }
    public static AppSettings Load() => File.Exists(FilePath) ? JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(FilePath)) ?? new() : new();
    public string GetApiKey() => string.IsNullOrEmpty(EncryptedApiKey) ? "" : Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(EncryptedApiKey), null, DataProtectionScope.CurrentUser));
    public string GetSmtpPassword() => string.IsNullOrEmpty(EncryptedSmtpPassword) ? ""
        : Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(EncryptedSmtpPassword), null, DataProtectionScope.CurrentUser));

    public void SetSmtpPassword(string password) => EncryptedSmtpPassword = string.IsNullOrEmpty(password) ? ""
        : Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(password), null, DataProtectionScope.CurrentUser));

    public void Save(string url, string key, Form form)
    {
        ApiUrl = url; EncryptedApiKey = Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(key), null, DataProtectionScope.CurrentUser));
        Width = form.RestoreBounds.Width; Height = form.RestoreBounds.Height; Maximized = form.WindowState == FormWindowState.Maximized;
        Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
        File.WriteAllText(FilePath + ".tmp", JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true }));
        File.Move(FilePath + ".tmp", FilePath, true);
    }
}
