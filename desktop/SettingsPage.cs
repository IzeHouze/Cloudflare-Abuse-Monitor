using System.Text.Json;

sealed partial class MainWindow
{
    readonly Label smtpSummary = new() { AutoSize = true, Text = "SMTP is not configured." };

    void ConfigureSettingsPage(View view)
    {
        var layout = view.Layout;
        layout.Controls.Remove(view.Actions);
        layout.RowCount = 4;
        layout.RowStyles.Clear();
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.SetRow(view.Split!, 3);

        var sections = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 2 };
        sections.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 60));
        sections.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 40));
        layout.Controls.Add(sections, 0, 0);

        var connection = AddControlGroup(sections, 0, "API connection");
        sections.SetColumnSpan(connection.Parent!, 2);
        ConfigureConnectionSettings(view, connection);

        var smtp = AddControlGroup(sections, 0, "SMTP", row: 1);
        smtp.Controls.Add(smtpSummary, 0, smtp.RowCount++);
        smtp.SizeChanged += (_, _) => WrapSettingsLabels(smtp, smtpSummary);
        var smtpActions = AddControlRow(smtp);
        Add(view, "SMTP settings…", async () =>
        {
            await ConfigureSmtp();
            UpdateSmtpSummary();
        }, smtpActions);

        var display = AddControlGroup(sections, 1, "Display", row: 1);
        var localTime = new CheckBox { Text = "Display local time", AutoSize = true };
        display.Controls.Add(localTime, 0, display.RowCount++);
        localTime.CheckedChanged += (_, _) =>
        {
            displayLocalTime = localTime.Checked;
            foreach (var page in views.Values)
                page.Grid.Invalidate();
        };

        var pageActions = AddControlRow(layout, 1);
        Add(view, "Save settings", () =>
        {
            SaveSettings();
            return Task.CompletedTask;
        }, pageActions);
        var diagnosticToggle = new Button { Text = "Show diagnostics", AutoSize = true };
        pageActions.Controls.Add(diagnosticToggle);

        var diagnostics = view.Actions;
        var results = view.Split!;
        diagnostics.AccessibleName = "Diagnostic commands";
        results.AccessibleName = "Diagnostic results";
        layout.Controls.Add(diagnostics, 0, 2);
        Add(view, "Core configuration", () => Request("GET", "configuration"), diagnostics);
        Add(view, "Versions", () => Request("GET", "versions"), diagnostics);
        Add(view, "OpenAPI", async () =>
        {
            await Request("GET", "openapi.json");
            if (results.Panel2Collapsed)
                await ToggleJson(view);
        }, diagnostics);
        Add(view, "Show / hide JSON", () => ToggleJson(view), diagnostics);
        Add(view, "Copy JSON", () => CopyJson(view), diagnostics);

        sections.TabIndex = 0;
        pageActions.TabIndex = 1;
        diagnostics.TabIndex = 2;
        results.TabIndex = 3;
        bool diagnosticsOpen = false;
        diagnostics.Visible = false;
        results.Visible = false;
        diagnosticToggle.Click += (_, _) =>
        {
            diagnosticsOpen = !diagnosticsOpen;
            diagnostics.Visible = diagnosticsOpen;
            results.Visible = diagnosticsOpen;
            diagnosticToggle.Text = diagnosticsOpen ? "Hide diagnostics" : "Show diagnostics";
        };
    }

    void ConfigureConnectionSettings(View view, TableLayoutPanel connection)
    {
        var fields = CreateFieldLayout();
        fields.Margin = Padding.Empty;
        connection.Controls.Add(fields, 0, connection.RowCount++);
        url.AccessibleName = "API URL";
        key.AccessibleName = "API key";
        AddLabeledField(fields, "API URL", url);
        AddLabeledField(fields, "API key", key);

        connection.Controls.Add(clientCertificateStatus, 0, connection.RowCount++);
        clientCertificateStatus.Margin = new Padding(3, 4, 3, 2);
        var actions = AddControlRow(connection);
        Add(view, "Select client certificate…", SelectClientCertificate, actions);
        Add(view, "Clear client certificate", ClearClientCertificate, actions);

        var result = new Label { AutoSize = true, Text = "Connection not tested", Margin = new Padding(3, 4, 3, 2) };
        Add(view, "Test connection", async () =>
        {
            result.Text = "Testing connection…";
            try
            {
                var health = await ReadApiResponse("GET", "health");
                result.Text = health.ValueKind == JsonValueKind.Object
                    && health.TryGetProperty("status", out var status)
                    && status.ValueKind == JsonValueKind.String
                    && status.GetString() == "ok"
                    ? "Connection OK"
                    : "API reachable. Unexpected health response.";
                message.Text = result.Text;
            }
            catch (Exception ex)
            {
                result.Text = "Connection test failed. " + ex.Message;
                message.Text = "Connection test failed.";
            }
        }, actions);
        connection.Controls.Add(result, 0, connection.RowCount++);
        connection.SizeChanged += (_, _) => WrapSettingsLabels(connection, clientCertificateStatus, result);
        url.TextChanged += (_, _) => result.Text = "Connection not tested";
        key.TextChanged += (_, _) => result.Text = "Connection not tested";
        clientCertificateStatus.TextChanged += (_, _) => result.Text = "Connection not tested";
    }

    static void WrapSettingsLabels(Control container, params Label[] labels)
    {
        var limit = new Size(Math.Max(100, container.ClientSize.Width - 12), 0);
        foreach (var label in labels)
            label.MaximumSize = limit;
    }

    void UpdateSmtpSummary()
    {
        smtpSummary.Text = string.IsNullOrWhiteSpace(settings.SmtpHost)
            ? "SMTP is not configured."
            : $"Server: {settings.SmtpHost}:{settings.SmtpPort} (STARTTLS){Environment.NewLine}Send as: {settings.SmtpFrom}";
    }
}
