using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Drawing;
using System.Windows.Forms;

internal static class Program
{
    [STAThread]
    private static void Main()
    {
        ApplicationConfiguration.Initialize();
        Application.Run(new MainWindow());
    }
}

sealed partial class MainWindow : Form
{
    readonly HttpClient http = CreateApiClient();

    readonly TextBox url = new()
    {
        PlaceholderText = "https://server.example/api/v1/",
        Width = 420
    };

    readonly TextBox key = new()
    {
        UseSystemPasswordChar = true,
        Width = 340
    };

    readonly Label message = new()
    {
        AutoSize = true,
        Text = "Ready"
    };

    readonly Label connectionStatus = new()
    {
        AutoSize = true,
        Text = "Not tested"
    };

    readonly TabControl tabs = new()
    {
        Dock = DockStyle.Fill
    };

    readonly Dictionary<TabPage, View> views = new();

    readonly TextBox recipient = new()
    {
        Width = 340,
        ReadOnly = true,
        PlaceholderText = "No recipient returned"
    };

    readonly Label destinationStatus = new()
    {
        AutoSize = true,
        Text = "Select a report and load its details."
    };

    View reportView = null!;
    AppSettings settings = new();
    bool busy;
    bool settingsLoaded = true;
    View active = null!;

    DataGridView grid => active.Grid;
    TextBox output => active.Output;

    sealed class View
    {
        public SplitContainer? Split;
        public string LastMessage = "Ready";
        public ComboBox? Window;
        public NumericUpDown? Hours;
        public NumericUpDown? MinimumScore;
        public string? LoadedWindow;
        public decimal LoadedHours;

        public FlowLayoutPanel Actions = new()
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            WrapContents = true,
            Padding = new Padding(4)
        };

        public DataGridView Grid = new()
        {
            Dock = DockStyle.Fill,
            ReadOnly = true,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.DisplayedCells,
            SelectionMode = DataGridViewSelectionMode.CellSelect,
            MultiSelect = false,
            BackgroundColor = SystemColors.Window,
            RowHeadersVisible = false
        };

        public TextBox Output = new()
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Both,
            WordWrap = false,
            Font = new Font("Consolas", 10)
        };

        public TextBox Id = new()
        {
            Width = 240,
            PlaceholderText = "IP address or ID"
        };

        public TextBox Body = new()
        {
            Width = 220,
            Text = "{}"
        };
    }

    public MainWindow()
    {
        Text = "Cloudflare Abuse Monitor • v"
            + typeof(Program).Assembly.GetName().Version!.ToString(3);
        Width = 1250;
        Height = 850;
        MinimumSize = new Size(850, 600);
        this.Icon =System.Drawing.Icon.ExtractAssociatedIcon(
            Application.ExecutablePath);

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 3,
            Padding = new Padding(10)
        };

        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        Controls.Add(layout);

        var header = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true
        };

        header.Controls.Add(
            new Label
            {
                Text = "Cloudflare Abuse Monitor  |  Connection:",
                AutoSize = true
            });
        header.Controls.Add(connectionStatus);

        layout.Controls.Add(header, 0, 0);
        layout.Controls.Add(tabs, 0, 1);
        layout.Controls.Add(message, 0, 2);

        var dash = CreateView("Dashboard");
        Add(dash, "Health", () => Request("GET", "health"));
        Add(dash, "Service status", () => Request("GET", "status"));
        Add(dash, "Statistics", () => Request("GET", "statistics"));
        Add(
            dash,
            "Classifications",
            () => Request("GET", "statistics/classifications"));

        Add(dash, "Detailed health", () => Request("GET", "health/detail"));
        Add(dash, "Versions", () => Request("GET", "versions"));

        var scores = CreateView("Threat Scores", true);
        ConfigureWindows(scores, true, true);
        Add(scores, "Refresh scores", () => Request("GET", WindowRoute(scores, "scores", true)));
        Add(scores, "IP details", () => Detail(scores, "scores"));

        var investigation = CreateView("IP Investigation", true);
        ConfigureWindows(investigation, true, true);
        ConfigureInvestigation(investigation);

        var jobs = CreateView("Evaluation", true);
        ConfigureWindows(jobs, false, true);
        Add(jobs, "Explain all IPs", () => Request("GET", WindowRoute(jobs, "evaluation/detail")));
        Add(jobs, "Explain selected IP", () => ExplainIp(jobs));
        Add(jobs, "Run evaluation (analysis only)", () => ConfirmRequest("POST", WindowRoute(jobs, "evaluation/run")));
        Add(jobs, "Job status", () => Detail(jobs, "jobs"));

        var candidates = CreateView("Report Candidates", true);
        ConfigureWindows(candidates, false, false);
        Add(
            candidates,
            "Refresh candidates",
            () => Request("GET", WindowRoute(candidates, "candidates")));
        Add(
            candidates,
            "Candidate details",
            () => Detail(candidates, "candidates"));

        var reports = CreateView("Abuse Reports", true);
        reportView = reports;
        ConfigureReportPages(reports);
        Add(
            reports,
            "Report detail",
            () => Detail(reports, "reports"));
        Add(
            reports,
            "Report content",
            () => Detail(reports, "reports", "/content"));

        Add(reports, "Reporting policy", () => ShowReportingPolicy(false));
        Add(reports, "Generate Reports (Configured Policy)", () => ShowReportingPolicy(true));
        Add(reports, "Refresh report", () => WithId(reports,
            id => ConfirmRequest("POST", "reports/" + id + "/refresh")));
        Add(reports, "Check generation job", () => CheckGenerationJob());

        var status = reportStatus = new ComboBox
        {
            DropDownStyle = ComboBoxStyle.DropDownList,
            Width = 120
        };
        status.Items.AddRange(
            new object[]
            {
                "Approved",
                "Deferred",
                "Dismissed",
                "Submitted"
            });
        status.SelectedIndex = -1;

        var reference = new TextBox
        {
            Width = 200,
            PlaceholderText = "Submission reference"
        };

        reports.Actions.Controls.Add(status);
        reports.Actions.Controls.Add(reference);
        Add(
            reports,
            "Update report status",
            () => WithId(
                reports,
                id =>
                {
                    if (status.SelectedIndex < 0 || loadedReportId != reports.Id.Text.Trim())
                    {
                        throw new InvalidOperationException("Load report details and select a status first.");
                    }

                    var payload = new Dictionary<string, string>
                    {
                        ["status"] = status.Text
                    };

                    if (status.Text == "Submitted"
                        && !string.IsNullOrWhiteSpace(reference.Text))
                    {
                        payload["reference"] = reference.Text.Trim();
                    }

                    return Write(
                        "PATCH",
                        "reports/" + id + "/status",
                        JsonSerializer.Serialize(payload));
                }));

        reports.Actions.Controls.Add(
            new Label
            {
                Text = "Abuse email:",
                AutoSize = true
            });
        reports.Actions.Controls.Add(recipient);
        Add(
            reports,
            "Copy email",
            () =>
            {
                if (recipient.Text.Length > 0)
                {
                    Clipboard.SetText(recipient.Text);
                }

                return Task.CompletedTask;
            });
        Add(reports, "Find recipient", () => Detail(reports, "reports"));
        reports.Actions.Controls.Add(destinationStatus);
        reports.Id.TextChanged += (_, _) =>
        {
            ClearRecipient();
            ResetReportSelection();
        };
        Add(reports, "Draft email", () => WithId(reports, DraftReportEmail));
        Add(reports, "Resolve email attempt", () => WithId(reports, ResolveReportEmail));
        Add(reports, "View report text", () => ShowReportText());
        Add(reports, "Copy report", () => CopyReportText());

        reports.Grid.CellClick += (_, e) =>
        {
            if (e.RowIndex < 0)
            {
                return;
            }

            ClearRecipient();
            var row = reports.Grid.Rows[e.RowIndex];
            var fields = new Dictionary<string, string>();

            foreach (DataGridViewCell cell in row.Cells)
            {
                fields[cell.OwningColumn.Name] =
                    Convert.ToString(cell.Value) ?? "";
            }

            using var doc = JsonDocument.Parse(
                JsonSerializer.Serialize(fields));
            ShowRecipient(doc.RootElement);
            CaptureReport(doc.RootElement);
        };

        var collections = CreateView("Collections");
        ConfigureCollections(collections);

        var exclusions = CreateView("Exclusions", true);
        ConfigureExclusions(exclusions);

        var config = CreateView("Settings & Diagnostics");
        Add(config, "Core configuration", () => Request("GET", "configuration"));
        Add(config, "Versions", () => Request("GET", "versions"));
        var localTime = new CheckBox { Text = "Display local time", AutoSize = true };
        config.Actions.Controls.Add(localTime);
        localTime.CheckedChanged += (_, _) =>
        {
            displayLocalTime = localTime.Checked;
            foreach (var view in views.Values)
            {
                view.Grid.Invalidate();
            }
        };
        tabs.SelectedIndexChanged += (_, _) =>
        {
            if (tabs.SelectedTab != null && views.TryGetValue(tabs.SelectedTab, out var selected))
            {
                active = selected;
                message.Text = selected.LastMessage;
            }
        };
        config.Actions.Controls.AddRange(
            new Control[]
            {
                new Label
                {
                    Text = "API URL",
                    AutoSize = true
                },
                url,
                new Label
                {
                    Text = "API key",
                    AutoSize = true
                },
                key,
                clientCertificateStatus
            });
        Add(config, "Select client certificate", SelectClientCertificate);
        Add(config, "Clear client certificate", ClearClientCertificate);
        Add(config, "SMTP settings", ConfigureSmtp);
        Add(
            config,
            "Test connection",
            () => Request("GET", "health"));
        Add(
            config,
            "OpenAPI",
            () => Request("GET", "openapi.json"));
        Add(
            config,
            "Save settings",
            () =>
            {
                SaveSettings();
                return Task.CompletedTask;
            });

        scores.Grid.ContextMenuStrip!.Items.Add(
            "View candidate",
            null,
            async (_, _) =>
            {
                if (busy)
                {
                    return;
                }

                var row = scores.Grid.CurrentCell?.OwningRow;
                var col = scores.Grid.Columns
                    .Cast<DataGridViewColumn>()
                    .FirstOrDefault(
                        c => new[] { "ClientIP", "client_ip", "ip" }
                            .Contains(
                                c.Name,
                                StringComparer.OrdinalIgnoreCase));
                var ip = row != null && col != null
                    ? Convert.ToString(row.Cells[col.Index].Value)
                    : null;

                if (string.IsNullOrWhiteSpace(ip))
                {
                    message.Text =
                        "Select a row containing an IP address first.";
                    return;
                }

                tabs.SelectedTab = views
                    .First(p => p.Value == candidates)
                    .Key;
                candidates.Id.Text = ip;
                active = candidates;

                try
                {
                    CarryWindow(scores, candidates);
                    await Detail(candidates, "candidates");
                }
                catch (Exception ex)
                {
                    message.Text = ex.Message;
                }
            });

        AddInvestigationMenu(scores, investigation);
        AddInvestigationMenu(candidates, investigation);
        AddInvestigationMenu(reports, investigation);
        AddInvestigationMenu(jobs, investigation);

        tabs.SelectedIndex = 0;
        active = dash;

        try
        {
            settings = AppSettings.Load();

            if (!string.IsNullOrWhiteSpace(settings.ApiUrl))
            {
                url.Text = settings.ApiUrl;
            }

            UpdateClientCertificateStatus();
            key.Text = settings.GetApiKey();
            Width = Math.Max(
                MinimumSize.Width,
                Math.Min(
                    settings.Width,
                    Screen.PrimaryScreen!.WorkingArea.Width));
            Height = Math.Max(
                MinimumSize.Height,
                Math.Min(
                    settings.Height,
                    Screen.PrimaryScreen!.WorkingArea.Height));

            if (settings.Maximized)
            {
                WindowState = FormWindowState.Maximized;
            }
        }
        catch (Exception ex)
        {
            settingsLoaded = false;
            message.Text =
                "Settings load failed; automatic overwrite disabled: "
                + ex.Message;
        }

        FormClosed += (_, _) => http.Dispose();
        FormClosing += (_, e) =>
        {
            if (busy)
            {
                e.Cancel = true;
                return;
            }

            if (settingsLoaded)
            {
                SaveSettings();
            }
        };
    }

    bool SaveSettings()
    {
        try
        {
            settings.Save(url.Text.Trim(), key.Text.Trim(), this);
            settingsLoaded = true;
            message.Text = "Settings saved";
            return true;
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                "Unable to save settings: " + ex.Message);
            return false;
        }
    }

    View CreateView(string name, bool hasId = false)
    {
        var page = new TabPage(name);
        var v = new View();
        ConfigureGridPresentation(v);
        views.Add(page, v);
        tabs.TabPages.Add(page);

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 2
        };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        page.Controls.Add(layout);
        layout.Controls.Add(v.Actions, 0, 0);

        var split = new SplitContainer
        {
            Dock = DockStyle.Fill,
            Orientation = Orientation.Horizontal
        };
        v.Split = split;
        split.Panel1.Controls.Add(v.Grid);
        split.Panel2.Controls.Add(v.Output);
        layout.Controls.Add(split, 0, 1);
        split.Panel2Collapsed = true;

        v.Grid.AlternatingRowsDefaultCellStyle.BackColor =
            Color.FromArgb(240, 245, 250);
        Add(
            v,
            "Show / hide JSON",
            () =>
            {
                split.Panel2Collapsed = !split.Panel2Collapsed;

                if (!split.Panel2Collapsed && split.Height > 200)
                {
                    split.SplitterDistance = split.Height * 2 / 3;
                }

                return Task.CompletedTask;
            });
        Add(
            v,
            "Copy JSON",
            () =>
            {
                if (v.Output.Text.Length > 0)
                {
                    Clipboard.SetText(v.Output.Text);
                }

                return Task.CompletedTask;
            });

        if (hasId)
        {
            v.Actions.Controls.Add(v.Id);
        }

        void SelectId(int row)
        {
            if (row < 0)
            {
                return;
            }

            foreach (var name in new[]
            {
                "ReportID",
                "ReportId",
                "report_id",
                "JobID",
                "job_id",
                "id",
                "ClientIP",
                "client_ip",
                "ip"
            })
            {
                var col = v.Grid.Columns
                    .Cast<DataGridViewColumn>()
                    .FirstOrDefault(
                        c => string.Equals(
                            c.Name,
                            name,
                            StringComparison.OrdinalIgnoreCase));

                if (col != null)
                {
                    v.Id.Text =
                        Convert.ToString(
                            v.Grid.Rows[row].Cells[col.Index].Value)
                        ?? "";
                    break;
                }
            }
        }

        v.Grid.CellClick += (_, e) =>
        {
            if (hasId)
            {
                SelectId(e.RowIndex);
            }
        };

        var menu = new ContextMenuStrip();
        menu.Items.Add(
            "Copy cell",
            null,
            (_, _) =>
            {
                var value = Convert.ToString(
                    v.Grid.CurrentCell?.Value);

                if (!string.IsNullOrEmpty(value))
                {
                    Clipboard.SetText(value);
                }
            });

        if (hasId)
        {
            menu.Items.Add(
                "Use selected identifier",
                null,
                (_, _) => SelectId(
                    v.Grid.CurrentCell?.RowIndex ?? -1));
        }

        v.Grid.ContextMenuStrip = menu;
        v.Grid.CellMouseDown += (_, e) =>
        {
            if (e.Button == MouseButtons.Right
                && e.RowIndex >= 0
                && e.ColumnIndex >= 0)
            {
                v.Grid.CurrentCell =
                    v.Grid.Rows[e.RowIndex].Cells[e.ColumnIndex];
            }
        };

        return v;
    }

    void Add(View v, string caption, Func<Task> run)
    {
        var b = new Button
        {
            Text = caption,
            AutoSize = true
        };

        b.Click += async (_, _) =>
        {
            if (busy)
            {
                return;
            }

            active = v;

            try
            {
                await run();
            }
            catch (Exception ex)
            {
                message.Text = ex.Message;
            }
            finally
            {
                v.LastMessage = message.Text;
            }
        };

        v.Actions.Controls.Add(b);
    }

    Task WithId(View v, Func<string, Task> run)
    {
        if (string.IsNullOrWhiteSpace(v.Id.Text))
        {
            throw new InvalidOperationException(
                "Enter an IP address or ID first.");
        }

        return run(Uri.EscapeDataString(v.Id.Text.Trim()));
    }

    Task Detail(
        View v,
        string route,
        string suffix = "")
        => WithId(
            v,
            id => Request("GET", route is "scores" or "candidates"
                ? WindowRoute(v, route + "/" + id)
                : route + "/" + id + suffix));

    async Task Write(string method, string route, string json)
    {
        using var parsed = JsonDocument.Parse(json);

        if (MessageBox.Show(
                $"{method} {route}\n\n{json}\n\nContinue?",
                "Confirm API change",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning)
            == DialogResult.Yes)
        {
            await Request(method, route, json);
        }
    }

    async Task Request(
        string method,
        string route,
        string? json = null,
        Action<JsonElement>? inspect = null)
    {
        var root = GetApiRoot();

        if (string.IsNullOrWhiteSpace(key.Text))
        {
            throw new InvalidOperationException("Enter an API key.");
        }

        if (active == reportView
            && !route.EndsWith("/email-attempt", StringComparison.Ordinal)
            && route != "reports/"
                + Uri.EscapeDataString(reportView.Id.Text.Trim())
                + "/content")
        {
            ClearRecipient();
        }

        var wasBusy = busy;
        busy = true;
        tabs.Enabled = false;
        message.Text = "Requesting " + route;

        try
        {
            using var request = new HttpRequestMessage(
                new HttpMethod(method),
                new Uri(root, route));
            request.Headers.Add("X-API-KEY", key.Text.Trim());

            if (json != null)
            {
                request.Content = new StringContent(
                    json,
                    Encoding.UTF8,
                    "application/json");
            }

            using var certificate = LoadClientCertificate(request.RequestUri!);
            using var certificateClient = certificate == null ? null : CreateApiClient(certificate);
            using var response = await (certificateClient ?? http).SendAsync(request);
            var raw = await response.Content.ReadAsStringAsync();

            connectionStatus.Text = response.IsSuccessStatusCode
                ? "API reachable"
                : "HTTP error";
            message.Text =
                $"HTTP {(int)response.StatusCode} "
                + $"{response.ReasonPhrase} — {route}";
            if (inspect != null)
            {
                if (!response.IsSuccessStatusCode)
                {
                    var detail = "";
                    try
                    {
                        using var error = JsonDocument.Parse(raw);
                        if (error.RootElement.ValueKind == JsonValueKind.Object
                            && error.RootElement.TryGetProperty("detail", out var value)
                            && value.ValueKind == JsonValueKind.String)
                            detail = " — " + value.GetString();
                    }
                    catch (JsonException)
                    {
                    }
                    throw new InvalidOperationException(message.Text + detail);
                }
                using var policyDocument = JsonDocument.Parse(raw);
                inspect(policyDocument.RootElement);
                return;
            }
            message.Text += OperationWindowLabel(route);
            grid.Rows.Clear();
            grid.Columns.Clear();
            output.Text = raw;

            try
            {
                using var doc = JsonDocument.Parse(raw);
                output.Text = JsonSerializer.Serialize(
                    doc.RootElement,
                    new JsonSerializerOptions { WriteIndented = true });
                Populate(doc.RootElement);
                if (response.IsSuccessStatusCode)
                {
                    PresentResponse(route, doc.RootElement);
                    PresentExtended(route, doc.RootElement);
                    if (route.StartsWith("scores", StringComparison.Ordinal) || route.StartsWith("candidates", StringComparison.Ordinal) || route.StartsWith("evaluation/", StringComparison.Ordinal))
                    {
                        active.LoadedWindow = active.Window?.Text;
                        active.LoadedHours = active.Hours?.Value ?? 0;
                    }
                }

                if (route.StartsWith("evaluation/detail", StringComparison.Ordinal)
                    || route == "health/detail" || route == "configuration"
                    || route == "exclusions" || route.StartsWith("collections?", StringComparison.Ordinal)
                    || !response.IsSuccessStatusCode)
                {
                    if (active.Split is { } details)
                    {
                        details.Panel2Collapsed = false;
                        if (details.Height > 200)
                        {
                            details.SplitterDistance = details.Height / 2;
                        }
                    }
                }

                if (response.IsSuccessStatusCode
                    && active == reportView
                    && method == "GET"
                    && route == "reports/"
                        + Uri.EscapeDataString(
                            reportView.Id.Text.Trim()))
                {
                    ShowRecipient(doc.RootElement);
                }
            }
            catch (JsonException)
            {
            }
        }
        catch
        {
            connectionStatus.Text = "Request failed";
            throw;
        }
        finally
        {
            active.LastMessage = message.Text;
            busy = wasBusy;
            tabs.Enabled = !wasBusy;
        }
    }

    void ClearRecipient()
    {
        recipient.Clear();
        destinationStatus.Text =
            "Select a report and load its details.";
    }

    void ShowRecipient(JsonElement root)
    {
        var result = AbuseContactLookup.Find(root);
        recipient.Text = string.Join("; ", result.Addresses);
        destinationStatus.Text = result.Addresses.Length == 0
            ? "No abuse email returned; inspect report JSON."
            : $"{result.Source} | Contact: {result.Status} "
                + $"| Method: {result.Method} — review before sending.";
    }

    void Populate(JsonElement root)
    {
        JsonElement data = root;

        if (root.ValueKind == JsonValueKind.Object)
        {
            foreach (var p in root.EnumerateObject())
            {
                if (p.Value.ValueKind == JsonValueKind.Array
                    && p.Value.GetArrayLength() > 0
                    && p.Value[0].ValueKind == JsonValueKind.Object)
                {
                    data = p.Value;
                    break;
                }
            }
        }

        var rows = data.ValueKind == JsonValueKind.Array
            ? data.EnumerateArray()
                .Where(x => x.ValueKind == JsonValueKind.Object)
                .ToArray()
            : data.ValueKind == JsonValueKind.Object
                ? new[] { data }
                : Array.Empty<JsonElement>();

        var columns = rows
            .SelectMany(
                x => x.EnumerateObject().Select(p => p.Name))
            .Distinct()
            .ToArray();

        foreach (var c in columns)
        {
            grid.Columns.Add(c, FriendlyHeading(c));
            grid.Columns[c].SortMode =
                DataGridViewColumnSortMode.Automatic;
        }

        if (columns.Length == 0)
        {
            return;
        }

        foreach (var r in rows)
        {
            grid.Rows.Add(
                columns
                    .Select(
                        c => r.TryGetProperty(c, out var v)
                            ? (object)v.ToString()
                            : "")
                    .ToArray());
        }

        LimitColumnWidths(grid);
    }
}
