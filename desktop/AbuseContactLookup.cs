using System.Text.Json;
using System.Net.Mail;

internal static class AbuseContactLookup
{
    internal record Result(string[] Addresses, string Source, string Status, string Method);

    static JsonElement Decode(JsonElement node)
    {
        for (int i = 0; i < 4 && node.ValueKind == JsonValueKind.String; i++)
        {
            var text = node.GetString()?.Trim();
            if (string.IsNullOrEmpty(text) || (text[0] != '{' && text[0] != '[')) break;
            try { using var doc = JsonDocument.Parse(text); node = doc.RootElement.Clone(); }
            catch (JsonException) { break; }
        }
        return node;
    }
    static JsonElement Get(JsonElement node, string name)
    {
        node = Decode(node);
        if (node.ValueKind == JsonValueKind.Object)
            foreach (var p in node.EnumerateObject())
                if (string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)) return Decode(p.Value);
        return default;
    }
    static string? Text(JsonElement node) => node.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(node.GetString()) ? node.GetString() : null;
    static IEnumerable<JsonElement> Items(JsonElement node) => node.ValueKind == JsonValueKind.Array ? node.EnumerateArray().ToArray() : Array.Empty<JsonElement>();
    internal static Result Find(JsonElement root)
    {
        var evidence = Get(root, "EvidenceJSON");
        var registry = Get(evidence, "Registry");
        var provider = Get(evidence, "Provider");
        var status = Text(Get(registry, "ContactStatus")) ?? Text(Get(provider, "RDAPContactStatus")) ?? "Unknown";
        var method = Text(Get(root, "ReportingMethod")) ?? Text(Get(provider, "ReportingMethod")) ?? Text(Get(registry, "ReportingMethod")) ?? "Unknown";
        var addresses = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Add(JsonElement value)
        {
            value = Decode(value);
            if (value.ValueKind == JsonValueKind.Array) { foreach (var item in Items(value)) Add(item); return; }
            if (value.ValueKind != JsonValueKind.String) return;
            foreach (var part in (value.GetString() ?? "").Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries))
                if (MailAddress.TryCreate(part.Trim(), out var address) && address.Address.Contains('@')) addresses.Add(address.Address);
        }
        Result Finish(string source) => new(addresses.OrderBy(x => x).ToArray(), source, status, method);
        Add(Get(root, "Recipient"));
        if (addresses.Count > 0) return Finish("Assigned recipient");
        Add(Get(provider, "AbuseEmail"));
        if (addresses.Count > 0) return Finish("Provider contact");
        foreach (var contact in Items(Get(registry, "AbuseContacts"))) Add(Get(contact, "Emails"));
        if (addresses.Count > 0) return Finish("RDAP contact");
        void VisitEntities(JsonElement node, int depth)
        {
            if (depth > 32) return;
            foreach (var entity in Items(Get(node, "entities")))
            {
                if (Items(Get(entity, "roles")).Any(r => string.Equals(Text(r), "abuse", StringComparison.OrdinalIgnoreCase)))
                {
                    var card = Items(Get(entity, "vcardArray")).ToArray();
                    if (card.Length > 1)
                        foreach (var field in Items(card[1]))
                        {
                            var parts = Items(field).ToArray();
                            if (parts.Length >= 4 && string.Equals(Text(parts[0]), "email", StringComparison.OrdinalIgnoreCase)) Add(parts[3]);
                        }
                }
                VisitEntities(entity, depth + 1);
            }
        }
        VisitEntities(Get(registry, "RawJSON"), 0);
        return Finish(addresses.Count > 0 ? "Raw RDAP abuse contact" : "None");
    }
}
