using System.Text.Json;
using System.Globalization;

sealed partial class MainWindow
{
    string generationJob = "";

    void ConfigureWindows(View view, bool custom, bool all)
    {
        var selector = view.Window = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 135 };
        selector.Items.AddRange(new object[] { "24h", "7d", "30d" });
        if (!custom || views.Any(x => x.Value == view && x.Key.Text == "IP Investigation")) selector.Items.Add("Configured");
        if (all) selector.Items.Add("all");
        if (custom) selector.Items.Add("Custom hours");
        selector.SelectedItem = custom ? "all" : "24h";
        view.Actions.Controls.Add(new Label { Text = "Window", AutoSize = true });
        view.Actions.Controls.Add(selector);
        if (custom)
        {
            var hours = view.Hours = new NumericUpDown { Minimum = 1, Maximum = 8760, Value = 72, Width = 75, Enabled = false };
            view.Actions.Controls.Add(hours);
            selector.SelectedIndexChanged += (_, _) => hours.Enabled = selector.Text == "Custom hours";
        }
        if (view.Id != null && views.Any(x => x.Value == view && x.Key.Text == "Threat Scores"))
        {
            view.MinimumScore = new NumericUpDown { Minimum = 0, Maximum = int.MaxValue, Width = 100 };
            view.Actions.Controls.Add(new Label { Text = "Min score", AutoSize = true });
            view.Actions.Controls.Add(view.MinimumScore);
        }
    }

    string WindowRoute(View view, string route, bool minimum = false)
    {
        string selected = view.Window?.Text ?? "24h";
        bool score = route == "scores" || route.StartsWith("scores/", StringComparison.Ordinal);
        bool explain = route.StartsWith("evaluation/detail", StringComparison.Ordinal);
        if (selected == "Custom hours" && !score || selected == "all" && !score && !explain)
            throw new InvalidOperationException("Select 24h, 7d or 30d for this operation (or Configured).");
        string Append(string key, string value) => (route.Contains('?') ? "&" : "?") + key + "=" + value;
        if (selected == "Custom hours")
            route += Append("hours", view.Hours!.Value.ToString(CultureInfo.InvariantCulture));
        else if (selected != "Configured")
            route += Append("window", selected);
        else if (score)
            throw new InvalidOperationException("Select an explicit score window to keep list and detail consistent.");
        if (minimum && view.MinimumScore != null)
            route += Append("min_score", view.MinimumScore.Value.ToString(CultureInfo.InvariantCulture));
        return route;
    }

    void CarryWindow(View source, View destination)
    {
        if (destination.Window == null || source.Window == null) return;
        string selected = source.LoadedWindow ?? source.Window.Text;
        if (!destination.Window.Items.Contains(selected))
            throw new InvalidOperationException("The selected observation window is not supported by this destination. Choose a supported window explicitly.");
        destination.Window.SelectedItem = selected;
        if (destination.Hours != null && source.Hours != null)
            destination.Hours.Value = source.LoadedWindow != null ? source.LoadedHours : source.Hours.Value;
    }

    async Task ConfirmRequest(string method, string route)
    {
        if (MessageBox.Show($"{method} {route}\n\nContinue?", "Confirm API operation", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) == DialogResult.Yes)
            await Request(method, route);
    }

    static string OperationWindowLabel(string route)
    {
        if (route == "reports/generate" || route.StartsWith("jobs/", StringComparison.Ordinal))
            return route == "reports/generate" ? " | Configured reporting policy" : " | Job result";
        if (!route.StartsWith("evaluation/", StringComparison.Ordinal) &&
            !route.StartsWith("scores", StringComparison.Ordinal) &&
            !route.StartsWith("candidates", StringComparison.Ordinal)) return "";
        var query = route.Split('?', 2);
        var parameters = query.Length == 2 ? query[1].Split('&') : Array.Empty<string>();
        var window = parameters.FirstOrDefault(p => p.StartsWith("window=", StringComparison.Ordinal));
        var hours = parameters.FirstOrDefault(p => p.StartsWith("hours=", StringComparison.Ordinal));
        string label = window != null ? window[7..] : hours != null ? hours[6..] + " hours" : "Configured";
        if (label == "all") label = route.StartsWith("evaluation/", StringComparison.Ordinal) ? "24h / 7d / 30d" : "All history";
        return " | Window: " + label + (route.StartsWith("evaluation/", StringComparison.Ordinal) ? " | Analysis only" : "");
    }

    async Task ShowReportingPolicy(bool generate)
    {
        string policy = "";
        await Request("GET", "configuration", inspect: config =>
        {
            if (config.ValueKind != JsonValueKind.Object ||
                !config.TryGetProperty("evaluation_window_hours", out var hours) ||
                !hours.TryGetInt32(out int baseHours) || baseHours < 1)
                throw new InvalidOperationException("Reporting policy could not be verified.");
            bool enabled = false;
            if (config.TryGetProperty("enable_long_term_candidates", out var flag))
            {
                if (flag.ValueKind != JsonValueKind.True && flag.ValueKind != JsonValueKind.False)
                    throw new InvalidOperationException("Invalid long-term reporting policy.");
                enabled = flag.GetBoolean();
            }
            policy = $"Configured primary window: {baseHours} hours\n" +
                $"Long-term report candidates: {(enabled ? "Enabled (7d and 30d)" : "Disabled")}\n\n" +
                "Report generation runs a fresh evaluation using server configuration. " +
                "It does not use the last manual evaluation or selected desktop window. " +
                "Existing exclusions, cooldowns and manual review remain in effect.";
        });
        message.Text = "Reporting policy retrieved (current server configuration).";
        if (!generate)
        {
            MessageBox.Show(policy, "Configured reporting policy", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }
        if (MessageBox.Show(policy + "\n\nGenerate reports now? Configuration may change before the job runs.",
            "Confirm report generation", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) == DialogResult.Yes)
            await Request("POST", "reports/generate");
    }

    Task CheckGenerationJob()
    {
        if (generationJob.Length == 0) throw new InvalidOperationException("Generate reports first, or use Evaluation > Job status with a known job ID.");
        return Request("GET", "jobs/" + Uri.EscapeDataString(generationJob));
    }

    void ConfigureReportPages(View view)
    {
        var limit = new NumericUpDown { Minimum = 1, Maximum = 200, Value = 50, Width = 65 };
        var offset = new NumericUpDown { Minimum = 0, Maximum = 1000000, Width = 90 };
        view.Actions.Controls.Add(new Label { Text = "Limit", AutoSize = true });
        view.Actions.Controls.Add(limit);
        view.Actions.Controls.Add(new Label { Text = "Offset", AutoSize = true });
        view.Actions.Controls.Add(offset);
        Task Load() => Request("GET", $"reports?limit={limit.Value:0}&offset={offset.Value:0}");
        Add(view, "Refresh list", Load);
        Add(view, "Previous page", async () => { offset.Value = Math.Max(0, offset.Value - limit.Value); await Load(); });
        Add(view, "Next page", async () => { offset.Value = Math.Min(offset.Maximum, offset.Value + limit.Value); await Load(); });
    }

    void PresentExtended(string route, JsonElement root)
    {
        if (route == "reports/generate" && root.ValueKind == JsonValueKind.Object && root.TryGetProperty("id", out var id))
            generationJob = id.ToString();
        if (!route.StartsWith("evaluation/detail", StringComparison.Ordinal) || root.ValueKind != JsonValueKind.Object) return;
        var rows = new List<(string Window, string IP, string Metric, string Value, string Threshold, string Remaining)>();
        void ReadWindow(string window, JsonElement data)
        {
            if (!data.TryGetProperty("Results", out var results) || results.ValueKind != JsonValueKind.Array) return;
            if (results.GetArrayLength() == 0) rows.Add((window, "", "No suspicious requests", "", "", ""));
            foreach (var result in results.EnumerateArray())
            {
                string ip = result.GetProperty("ClientIP").ToString();
                string Get(JsonElement obj, string name) => obj.TryGetProperty(name, out var v) ? v.ToString() : "";
                if (result.TryGetProperty("Thresholds", out var thresholds))
                    foreach (var metric in thresholds.EnumerateObject())
                        rows.Add((window, ip, metric.Name, Get(metric.Value, "Value"), Get(metric.Value, "Threshold"), Get(metric.Value, "Remaining")));
                foreach (var name in new[] { "Candidate", "Reasons", "Exclusions", "ReportSuppression", "ReportingEligible" })
                    rows.Add((window, ip, name, Get(result, name), "", ""));
                if (result.TryGetProperty("Behavior", out var behavior))
                    foreach (var metric in behavior.EnumerateObject())
                        rows.Add((window, ip, metric.Name, metric.Value.ToString(), "", ""));
            }
        }
        if (root.TryGetProperty("Windows", out var windows))
            foreach (var window in windows.EnumerateObject()) ReadWindow(window.Name, window.Value);
        else
        {
            ReadWindow(active.Window?.Text ?? "Configured", root);
            if (root.TryGetProperty("LongTermWindows", out var extended))
                foreach (var window in extended.EnumerateObject()) ReadWindow(window.Name, window.Value);
        }
        if (rows.Count == 0) return;
        grid.Rows.Clear(); grid.Columns.Clear();
        foreach (var name in new[] { "Window", "ClientIP", "Metric", "Value", "Threshold", "Remaining" }) grid.Columns.Add(name, FriendlyHeading(name));
        foreach (var row in rows) grid.Rows.Add(row.Window, row.IP, FriendlyHeading(row.Metric), row.Value, row.Threshold, row.Remaining);
        LimitColumnWidths(grid);
    }
}
