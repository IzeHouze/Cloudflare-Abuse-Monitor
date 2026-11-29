using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;

sealed partial class MainWindow
{
    ComboBox reportStatus = null!;
    string loadedReportId = "";
    string reportText = "";
    bool displayLocalTime;

    void ResetReportSelection()
    {
        loadedReportId = "";
        reportText = "";
        reportStatus.SelectedIndex = -1;
    }

    void CaptureReport(JsonElement root)
    {
        if (root.ValueKind != JsonValueKind.Object ||
            !root.TryGetProperty("ReportID", out var id) ||
            id.ToString() != reportView.Id.Text.Trim())
        {
            return;
        }

        if (root.TryGetProperty("ReportStatus", out var status))
        {
            loadedReportId = id.ToString();
            reportStatus.SelectedIndex = reportStatus.Items.IndexOf(status.ToString());
        }

        if (root.TryGetProperty("ReportBody", out var body))
        {
            reportText = body.ToString();
        }
    }

    Task ShowReportText()
    {
        if (string.IsNullOrWhiteSpace(reportText))
        {
            throw new InvalidOperationException("Load report detail or content first.");
        }

        using var dialog = new Form
        {
            Text = "Report " + reportView.Id.Text,
            Width = 850,
            Height = 650,
            StartPosition = FormStartPosition.CenterParent
        };
        var text = new TextBox
        {
            Multiline = true,
            ReadOnly = true,
            Dock = DockStyle.Fill,
            ScrollBars = ScrollBars.Vertical,
            Text = reportText.Replace("\r\n", "\n").Replace("\n", Environment.NewLine)
        };
        var copy = new Button { Text = "Copy report", Dock = DockStyle.Bottom };
        copy.Click += (_, _) => Clipboard.SetText(reportText);
        dialog.Controls.Add(text);
        dialog.Controls.Add(copy);
        dialog.ShowDialog(this);
        return Task.CompletedTask;
    }

    Task CopyReportText()
    {
        if (string.IsNullOrWhiteSpace(reportText))
        {
            throw new InvalidOperationException("Load report detail or content first.");
        }

        Clipboard.SetText(reportText);
        message.Text = "Report copied.";
        return Task.CompletedTask;
    }

    static string FriendlyHeading(string name)
    {
        return Regex.Replace(name.Replace('_', ' '), "(?<=[a-z0-9])(?=[A-Z])", " ");
    }

    void ConfigureGridPresentation(View view)
    {
        view.Grid.CellFormatting += (_, e) =>
        {
            if (e.ColumnIndex < 0 || e.Value is not string value)
            {
                return;
            }

            var name = view.Grid.Columns[e.ColumnIndex].Name;
            if (name.Equals("expires_at", StringComparison.OrdinalIgnoreCase) &&
                string.IsNullOrWhiteSpace(value))
            {
                e.Value = "Never";
                e.FormattingApplied = true;
            }
            else if (displayLocalTime && value.EndsWith("Z", StringComparison.Ordinal) &&
                DateTimeOffset.TryParseExact(value, "yyyy-MM-dd'T'HH:mm:ss'Z'",
                    CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var date))
            {
                e.Value = date.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss zzz");
                e.FormattingApplied = true;
            }
        };
    }

    static void LimitColumnWidths(DataGridView target)
    {
        target.AutoResizeColumns(DataGridViewAutoSizeColumnsMode.DisplayedCells);
        foreach (DataGridViewColumn column in target.Columns)
        {
            int width = Math.Min(360, Math.Max(75, column.Width));
            column.AutoSizeMode = DataGridViewAutoSizeColumnMode.None;
            column.Width = width;
        }
    }

    void PresentResponse(string route, JsonElement root)
    {
        if (active == reportView && route.StartsWith("reports/", StringComparison.Ordinal))
        {
            CaptureReport(root);
            if (route.EndsWith("/content", StringComparison.Ordinal) && reportText.Length > 0)
            {
                ShowReportText();
            }
        }

        if (route.StartsWith("evaluation/detail?", StringComparison.Ordinal) &&
            root.ValueKind == JsonValueKind.Object &&
            root.TryGetProperty("Thresholds", out var thresholds) &&
            thresholds.ValueKind == JsonValueKind.Object)
        {
            grid.Rows.Clear();
            grid.Columns.Clear();
            grid.Columns.Add("Criterion", "Criterion");
            grid.Columns.Add("Values", "Evaluation values");
            foreach (var criterion in thresholds.EnumerateObject())
            {
                string values = criterion.Value.ValueKind == JsonValueKind.Object
                    ? string.Join(" | ", criterion.Value.EnumerateObject().Select(p => FriendlyHeading(p.Name) + ": " + p.Value.ToString()))
                    : criterion.Value.ToString();
                grid.Rows.Add(FriendlyHeading(criterion.Name), values);
            }
            if (root.TryGetProperty("Candidate", out var candidate))
            {
                grid.Rows.Add("Candidate", candidate.ToString());
            }
            LimitColumnWidths(grid);
        }
    }
}
