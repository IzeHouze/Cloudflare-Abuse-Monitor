using System.Text.Json;

sealed partial class MainWindow
{
    readonly TextBox recipient = new() { ReadOnly = true, Width = 225, PlaceholderText = "No abuse email" };
    readonly Label destinationStatus = new() { AutoSize = true };
    readonly Label selectedReportStatus = new() { AutoSize = true };
    readonly ComboBox reportStatus = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 110 };
    readonly TextBox submissionReference = new() { Width = 200, PlaceholderText = "Submission reference (optional)" };
    Button draftReportButton = null!;
    Button resolveReportButton = null!;
    string loadedReportId = "";
    string reportText = "";
    string recipientDescription = "";

    void ConfigureAbuseReports(View view)
    {
        var layout = view.Layout;
        layout.Controls.Remove(view.Actions);
        layout.RowCount = 4;
        layout.RowStyles.Clear();
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.SetRow(view.Split!, 2);
        layout.Controls.Add(view.Actions, 0, 0);

        var limit = new NumericUpDown { Minimum = 1, Maximum = 200, Value = 50, Width = 64 };
        var offset = new NumericUpDown { Minimum = 0, Maximum = 1000000, Width = 88 };
        async Task LoadPage(decimal requestedOffset)
        {
            var list = await ReadApiResponse("GET", $"reports?limit={limit.Value:0}&offset={requestedOffset:0}");
            var previousId = view.Id.Text.Trim();
            view.Grid.Rows.Clear();
            view.Grid.Columns.Clear();
            ResetReportSelection();
            Populate(list);
            offset.Value = requestedOffset;

            if (view.Grid.Rows.Count == 0)
            {
                view.Id.Clear();
            }
            else
            {
                var row = view.Grid.Rows.Cast<DataGridViewRow>()
                    .FirstOrDefault(row => ReportCell(row, "ReportID") == previousId) ?? view.Grid.Rows[0];
                view.Grid.CurrentCell = row.Cells["ReportID"];
                SelectReportRow(row);
            }
            PresentReportPayload(list);
        }

        Add(view, "Refresh list", () => LoadPage(offset.Value));
        AddReportMenu(view.Actions, "Generation ▾",
            ("Generate reports…", () => ShowReportingPolicy(true)),
            ("Reporting policy", () => ShowReportingPolicy(false)),
            ("Check latest job", CheckGenerationJob));
        AddReportMenu(view.Actions, "Advanced ▾",
            ("Show / hide JSON", () => ToggleJson(view)),
            ("Copy JSON", () => CopyJson(view)));

        var groups = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 2 };
        groups.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 56));
        groups.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 44));
        layout.Controls.Add(groups, 0, 1);
        var report = ReportGroup(groups, 0, "Selected report");
        var email = ReportGroup(groups, 1, "Email submission");

        var reportActions = ReportControlRow(report);
        reportActions.Controls.Add(ReportLabel("Report ID"));
        view.Id.Width = 70;
        view.Id.PlaceholderText = "";
        view.Id.AccessibleName = "Report ID";
        reportActions.Controls.Add(view.Id);
        Add(view, "Load details", () => WithId(view, LoadReportDetails), reportActions);
        Add(view, "View report", async () =>
        {
            if (loadedReportId.Length == 0)
                await WithId(view, LoadReportDetails);
            await ShowReportText();
        }, reportActions);
        AddReportMenu(reportActions, "More ▾",
            ("Copy report text", CopyReportText),
            ("Refresh report content", () => WithId(view, RefreshReportContent)));

        var statusActions = ReportControlRow(report);
        statusActions.Controls.Add(ReportLabel("Status"));
        reportStatus.Items.AddRange(new object[] { "Approved", "Deferred", "Dismissed", "Submitted" });
        reportStatus.AccessibleName = "New report status";
        statusActions.Controls.Add(reportStatus);
        Add(view, "Update status", () => WithId(view, UpdateReportStatus), statusActions);
        selectedReportStatus.Margin = new Padding(6, 7, 3, 0);
        statusActions.Controls.Add(selectedReportStatus);
        var referenceActions = ReportControlRow(report);
        referenceActions.Controls.Add(submissionReference);
        referenceActions.Visible = false;
        reportStatus.SelectedIndexChanged += (_, _) =>
        {
            referenceActions.Visible = reportStatus.Text == "Submitted";
        };

        var emailActions = ReportControlRow(email);
        emailActions.Controls.Add(ReportLabel("To"));
        recipient.AccessibleName = "Abuse email recipient";
        emailActions.Controls.Add(recipient);
        Add(view, "Copy email", () =>
        {
            if (recipient.Text.Length > 0)
                Clipboard.SetText(recipient.Text);
            return Task.CompletedTask;
        }, emailActions);

        var sendActions = ReportControlRow(email);
        draftReportButton = Add(view, "Draft email", () => WithId(view, DraftReportEmail), sendActions);
        resolveReportButton = Add(view, "Resolve email attempt", () => WithId(view, ResolveReportEmail), sendActions);
        destinationStatus.Margin = new Padding(3, 2, 3, 5);
        email.Controls.Add(destinationStatus, 0, email.RowCount++);
        email.SizeChanged += (_, _) => destinationStatus.MaximumSize = new Size(Math.Max(100, email.ClientSize.Width - 10), 0);

        var footer = ReportControlRow(layout, 3);
        footer.Controls.Add(ReportLabel("Rows per page"));
        footer.Controls.Add(limit);
        footer.Controls.Add(ReportLabel("Offset"));
        footer.Controls.Add(offset);
        Add(view, "Previous page", () => LoadPage(Math.Max(0, offset.Value - limit.Value)), footer);
        Add(view, "Next page", () => LoadPage(Math.Min(offset.Maximum, offset.Value + limit.Value)), footer);

        view.Id.TextChanged += (_, _) =>
        {
            ResetReportSelection();
            var row = view.Grid.CurrentRow;
            if (ReportCell(row, "ReportID") == view.Id.Text.Trim())
                ShowCurrentReportStatus(ReportCell(row, "ReportStatus"));
            else
                view.Grid.ClearSelection();
        };
        view.Grid.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
        view.Grid.CurrentCellChanged += (_, _) =>
        {
            if (!busy && view.Grid.CurrentRow is { } row)
                SelectReportRow(row);
        };
        view.Grid.CellClick += (_, e) =>
        {
            if (e.RowIndex >= 0)
                SelectReportRow(view.Grid.Rows[e.RowIndex]);
        };
        ResetReportSelection();
    }

    void AddReportMenu(FlowLayoutPanel parent, string caption, params (string Caption, Func<Task> Run)[] actions)
    {
        var button = new Button { Text = caption, AutoSize = true };
        var menu = new ContextMenuStrip();
        foreach (var action in actions)
            menu.Items.Add(action.Caption, null, async (_, _) => await RunViewAction(reportView, action.Run));
        button.Click += (_, _) => menu.Show(button, new Point(0, button.Height));
        button.Disposed += (_, _) => menu.Dispose();
        parent.Controls.Add(button);
    }

    static TableLayoutPanel ReportGroup(TableLayoutPanel parent, int column, string title)
    {
        var group = new GroupBox
        {
            Text = title,
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(8)
        };
        var fields = new TableLayoutPanel { ColumnCount = 1, Dock = DockStyle.Top, AutoSize = true, Margin = Padding.Empty };
        group.Controls.Add(fields);
        parent.Controls.Add(group, column, 0);
        return fields;
    }

    static FlowLayoutPanel ReportControlRow(TableLayoutPanel parent, int? row = null)
    {
        var controls = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Margin = Padding.Empty
        };
        parent.Controls.Add(controls, 0, row ?? parent.RowCount++);
        return controls;
    }

    static Label ReportLabel(string text) => new() { Text = text, AutoSize = true, Margin = new Padding(3, 7, 3, 0) };

    static string ReportCell(DataGridViewRow? row, string field) =>
        row?.DataGridView?.Columns.Contains(field) == true ? Convert.ToString(row.Cells[field].Value) ?? "" : "";

    void SelectReportRow(DataGridViewRow row)
    {
        reportView.Id.Text = ReportCell(row, "ReportID");
        row.Selected = true;
        ShowCurrentReportStatus(ReportCell(row, "ReportStatus"));
    }

    void ShowCurrentReportStatus(string status)
    {
        selectedReportStatus.Text = status.Length > 0 ? "Current: " + status : "";
    }

    void ResetReportSelection()
    {
        loadedReportId = "";
        reportText = "";
        recipient.Clear();
        reportStatus.SelectedIndex = -1;
        submissionReference.Clear();
        ShowCurrentReportStatus("");
        draftReportButton.Enabled = false;
        resolveReportButton.Visible = false;
        recipientDescription = reportView.Id.Text.Trim().Length > 0
            ? "Load details to look up the recipient."
            : "Select a report.";
        destinationStatus.Text = recipientDescription;
        reportView.Output.Clear();
    }

    void CaptureReport(JsonElement root)
    {
        if (root.GetProperty("ReportID").ToString() != reportView.Id.Text.Trim())
            return;

        var status = root.GetProperty("ReportStatus").ToString();
        ShowCurrentReportStatus(status);
        if (reportView.Grid.Columns.Contains("ReportStatus"))
        {
            foreach (DataGridViewRow row in reportView.Grid.Rows)
            {
                if (ReportCell(row, "ReportID") == reportView.Id.Text.Trim())
                    row.Cells["ReportStatus"].Value = status;
            }
        }

        if (root.TryGetProperty("ReportBody", out var body))
        {
            loadedReportId = reportView.Id.Text.Trim();
            reportText = body.ToString();
            var contact = AbuseContactLookup.Find(root);
            recipient.Text = string.Join("; ", contact.Addresses);
            recipientDescription = contact.Addresses.Length == 0
                ? "No abuse email found."
                : $"{contact.Source} | Contact: {contact.Status} | Method: {contact.Method}";
        }

        var pending = PendingEmailAttempt(root) != null;
        draftReportButton.Enabled = status == "Approved" && !pending && recipient.Text.Length > 0;
        resolveReportButton.Visible = pending;
        destinationStatus.Text = pending ? "An email attempt is awaiting resolution." : recipientDescription;
    }

    async Task LoadReportDetails(string id)
    {
        var detail = await ReadApiResponse("GET", "reports/" + id);
        CaptureReport(detail);
        PresentReportPayload(detail);
    }

    async Task UpdateReportStatus(string id)
    {
        if (reportStatus.SelectedIndex < 0)
            throw new InvalidOperationException("Choose a new report status first.");
        var status = reportStatus.Text;
        var payload = new Dictionary<string, string> { ["status"] = status };
        if (status == "Submitted" && submissionReference.Text.Trim() is { Length: > 0 } reference)
            payload["reference"] = reference;
        var row = reportView.Grid.CurrentRow;
        var ip = ReportCell(row, "ReportID") == reportView.Id.Text.Trim()
            ? ReportCell(row, "ClientIP")
            : (await ReadApiResponse("GET", "reports/" + id)).GetProperty("ClientIP").ToString();
        if (MessageBox.Show(this, $"Change report #{id}{(ip.Length > 0 ? $" ({ip})" : "")} to {status}?",
            "Confirm report status", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
            return;

        var result = await ReadApiResponse("PATCH", "reports/" + id + "/status", JsonSerializer.Serialize(payload));
        CaptureReport(result);
        reportStatus.SelectedIndex = -1;
        submissionReference.Clear();
        PresentReportPayload(result);
    }

    async Task RefreshReportContent(string id)
    {
        if (MessageBox.Show(this, $"Refresh the content for report #{id}?", "Refresh report",
            MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
            return;
        await ReadApiResponse("POST", "reports/" + id + "/refresh");
        await LoadReportDetails(id);
    }

    void PresentReportPayload(JsonElement payload, bool show = false)
    {
        reportView.Output.Text = JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true });
        if (show && reportView.Split is { Panel2Collapsed: true })
            _ = ToggleJson(reportView);
    }
}
