using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

sealed partial class MainWindow
{
    readonly Label clientCertificateStatus = new()
    {
        AutoSize = true,
        Text = "Client certificate: none"
    };

    Uri GetApiRoot()
    {
        if (!Uri.TryCreate(
                url.Text.Trim().TrimEnd('/') + "/",
                UriKind.Absolute,
                out var root)
            || (root.Scheme != "https"
                && !(root.Scheme == "http" && root.IsLoopback))
            || root.UserInfo.Length != 0
            || root.Query.Length != 0
            || root.Fragment.Length != 0)
        {
            throw new InvalidOperationException(
                "Use an HTTPS API URL, or HTTP on loopback only.");
        }

        return root;
    }

    static HttpClient CreateApiClient(X509Certificate2? certificate = null)
    {
        var handler = new HttpClientHandler
        {
            AllowAutoRedirect = false,
            ClientCertificateOptions = ClientCertificateOption.Manual
        };
        if (certificate != null)
        {
            handler.ClientCertificates.Add(certificate);
        }

        return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(45) };
    }

    Task SelectClientCertificate()
    {
        var root = GetApiRoot();
        if (root.Scheme != Uri.UriSchemeHttps)
        {
            throw new InvalidOperationException("An HTTPS API URL is required for a client certificate.");
        }

        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var certificates = store.Certificates;
        try
        {
            var eligible = new X509Certificate2Collection();
            foreach (var certificate in certificates)
            {
                if (CanUseClientCertificate(certificate))
                {
                    eligible.Add(certificate);
                }
            }

            if (eligible.Count == 0)
            {
                throw new InvalidOperationException(
                    "No usable client certificate was found in your Windows Personal store. Import the certificate with its private key.");
            }

            var selected = X509Certificate2UI.SelectFromCollection(
                eligible,
                "Select API client certificate",
                $"Select the client certificate for {root.GetLeftPart(UriPartial.Authority)}.",
                X509SelectionFlag.SingleSelection,
                Handle);
            try
            {
                if (selected.Count > 0)
                {
                    settings.ClientCertificateThumbprint = selected[0].Thumbprint;
                    settings.ClientCertificateOrigin = root.GetLeftPart(UriPartial.Authority);
                    UpdateClientCertificateStatus();
                }
            }
            finally
            {
                foreach (var certificate in selected)
                {
                    certificate.Dispose();
                }
            }
        }
        finally
        {
            foreach (var certificate in certificates)
            {
                certificate.Dispose();
            }
        }

        return Task.CompletedTask;
    }

    Task ClearClientCertificate()
    {
        settings.ClientCertificateThumbprint = "";
        settings.ClientCertificateOrigin = "";
        UpdateClientCertificateStatus();
        return Task.CompletedTask;
    }

    void UpdateClientCertificateStatus()
    {
        clientCertificateStatus.Text = string.IsNullOrEmpty(settings.ClientCertificateThumbprint)
            ? "Client certificate: none"
            : $"Client certificate: {settings.ClientCertificateThumbprint} for {settings.ClientCertificateOrigin}";
    }

    X509Certificate2? LoadClientCertificate(Uri requestUri)
    {
        if (string.IsNullOrEmpty(settings.ClientCertificateThumbprint)
            || requestUri.Scheme != Uri.UriSchemeHttps
            || !string.Equals(
                settings.ClientCertificateOrigin,
                requestUri.GetLeftPart(UriPartial.Authority),
                StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        var certificates = store.Certificates;
        X509Certificate2? selected = null;
        try
        {
            selected = certificates.Cast<X509Certificate2>().FirstOrDefault(
                certificate => string.Equals(
                    certificate.Thumbprint,
                    settings.ClientCertificateThumbprint,
                    StringComparison.OrdinalIgnoreCase)
                && CanUseClientCertificate(certificate));
            return selected ?? throw new InvalidOperationException(
                "The selected client certificate is unavailable, expired, or has no usable private key. Select it again in Settings & Diagnostics.");
        }
        finally
        {
            foreach (var certificate in certificates)
            {
                if (!ReferenceEquals(certificate, selected))
                {
                    certificate.Dispose();
                }
            }
        }
    }

    static bool CanUseClientCertificate(X509Certificate2 certificate)
    {
        var now = DateTime.Now;
        return certificate.HasPrivateKey
            && certificate.NotBefore <= now
            && certificate.NotAfter >= now
            && (certificate.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault()
                is not { } keyUsage || keyUsage.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature))
            && (certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault()
                is not { } enhancedUsage || enhancedUsage.EnhancedKeyUsages.Cast<Oid>().Any(
                    oid => oid.Value is "1.3.6.1.5.5.7.3.2" or "2.5.29.37.0"));
    }
}
