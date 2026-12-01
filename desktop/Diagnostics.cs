using System.Net;
using System.Globalization;
using System.Text.Json;

sealed partial class MainWindow
{
    void ConfigureInvestigation(View view)
    {
        view.Id.PlaceholderText = "IPv4 or IPv6 address";
        Add(view, "Threat details", () => WithIp(view, ip => Request("GET", WindowRoute(view, "scores/" + ip))));
        Add(view, "Explain evaluation", () => ExplainIp(view));
        Add(view, "Candidate details", () => WithIp(view, ip => Request("GET", WindowRoute(view, "candidates/" + ip))));
    }

    Task WithIp(View view, Func<string, Task> action)
    {
        if (!IPAddress.TryParse(view.Id.Text.Trim(), out var ip))
        {
            throw new InvalidOperationException("Enter a valid IPv4 or IPv6 address.");
        }

        return action(Uri.EscapeDataString(ip.ToString()));
    }

    Task ExplainIp(View view)
    {
        return WithIp(view, ip => Request("GET", WindowRoute(view, "evaluation/detail?ip=" + ip)));
    }

    void AddInvestigationMenu(View source, View destination)
    {
        source.Grid.ContextMenuStrip!.Items.Add("Investigate IP", null, async (_, _) =>
        {
            if (busy)
            {
                return;
            }

            var row = source.Grid.CurrentCell?.OwningRow;
            var column = source.Grid.Columns.Cast<DataGridViewColumn>()
                .FirstOrDefault(c => new[] { "ClientIP", "client_ip", "ip" }
                    .Contains(c.Name, StringComparer.OrdinalIgnoreCase));

            if (row == null || column == null ||
                !IPAddress.TryParse(Convert.ToString(row.Cells[column.Index].Value), out var ip))
            {
                message.Text = "Select a row containing an IP address.";
                return;
            }

            tabs.SelectedTab = views.First(p => p.Value == destination).Key;
            destination.Id.Text = ip.ToString();
            active = destination;

            try
            {
                CarryWindow(source, destination);
                if (destination.Window?.Text == "Custom hours")
                    await WithIp(destination, value => Request("GET", WindowRoute(destination, "scores/" + value)));
                else
                    await ExplainIp(destination);
            }
            catch (Exception ex)
            {
                message.Text = ex.Message;
            }
        });
    }

    void ConfigureCollections(View view)
    {
        var limit = new NumericUpDown { Minimum = 1, Maximum = 200, Value = 25, Width = 65 };
        var offset = new NumericUpDown { Minimum = 0, Maximum = 1000000, Width = 90 };
        view.Actions.Controls.Add(new Label { Text = "Limit", AutoSize = true });
        view.Actions.Controls.Add(limit);
        view.Actions.Controls.Add(new Label { Text = "Offset", AutoSize = true });
        view.Actions.Controls.Add(offset);
        Task LoadPage()
        {
            return Request("GET", $"collections?limit={limit.Value:0}&offset={offset.Value:0}");
        }

        Add(view, "Load collections", LoadPage);
        Add(view, "Previous page", async () =>
        {
            offset.Value = Math.Max(0, offset.Value - limit.Value);
            await LoadPage();
        });
        Add(view, "Next page", async () =>
        {
            offset.Value = Math.Min(offset.Maximum, offset.Value + limit.Value);
            await LoadPage();
        });
        Add(view, "Coverage diagnostics", () => Request("GET", "health/detail"));
    }

    void ConfigureExclusions(View view)
    {
        view.Id.PlaceholderText = "CIDR (e.g. 192.0.2.1/32)";
        var reason = new TextBox { Width = 260, PlaceholderText = "Reason (required)" };
        var expiry = new TextBox { Width = 220, PlaceholderText = "Expiry UTC (optional)" };
        view.Actions.Controls.Add(new Label { Text = "Reason", AutoSize = true });
        view.Actions.Controls.Add(reason);
        view.Actions.Controls.Add(new Label { Text = "Expiry (UTC)", AutoSize = true });
        view.Actions.Controls.Add(expiry);
        Add(view, "List exclusions", () => Request("GET", "exclusions"));
        Add(view, "Add CIDR", async () =>
        {
            var cidr = ValidateCidr(view.Id.Text);
            if (string.IsNullOrWhiteSpace(reason.Text))
            {
                throw new InvalidOperationException("Enter an exclusion reason.");
            }

            var payload = new Dictionary<string, string>
            {
                ["cidr"] = cidr,
                ["reason"] = reason.Text.Trim()
            };

            if (!string.IsNullOrWhiteSpace(expiry.Text))
            {
                if (!DateTimeOffset.TryParseExact(expiry.Text.Trim(), "yyyy-MM-dd'T'HH:mm:ss'Z'",
                    CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var date)
                    || date <= DateTimeOffset.UtcNow)
                {
                    throw new InvalidOperationException("Enter a future UTC expiry as yyyy-MM-ddTHH:mm:ssZ.");
                }

                payload["expires_at"] = date.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
            }

            await Write("POST", "exclusions", JsonSerializer.Serialize(payload));
        });
        Add(view, "Remove CIDR", async () =>
        {
            var cidr = ValidateCidr(view.Id.Text);
            if (MessageBox.Show($"Remove exclusion {cidr}?", "Confirm exclusion removal",
                MessageBoxButtons.YesNo, MessageBoxIcon.Warning) == DialogResult.Yes)
            {
                await Request("DELETE", "exclusions?cidr=" + Uri.EscapeDataString(cidr));
            }
        });
        view.Grid.CellClick += (_, e) =>
        {
            if (e.RowIndex < 0)
            {
                return;
            }

            var column = view.Grid.Columns.Cast<DataGridViewColumn>()
                .FirstOrDefault(c => c.Name.Equals("cidr", StringComparison.OrdinalIgnoreCase));
            if (column != null)
            {
                view.Id.Text = Convert.ToString(view.Grid.Rows[e.RowIndex].Cells[column.Index].Value) ?? "";
            }
        };
    }

    static string ValidateCidr(string value)
    {
        var parts = value.Trim().Split('/');
        if (parts.Length != 2 || !IPAddress.TryParse(parts[0], out var address)
            || !int.TryParse(parts[1], out var prefix) || prefix < 0
            || prefix > address.GetAddressBytes().Length * 8)
        {
            throw new InvalidOperationException("Enter a valid IPv4 or IPv6 CIDR with prefix length.");
        }

        return value.Trim();
    }
}
