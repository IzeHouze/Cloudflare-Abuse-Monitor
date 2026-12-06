using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;

sealed partial class MainWindow
{
    const string PendingEmailPrefix = "smtp-pending:";

    Task ConfigureSmtp()
    {
        using var dialog = new Form
        {
            Text = "SMTP settings",
            ClientSize = new Size(510, 240),
            FormBorderStyle = FormBorderStyle.FixedDialog,
            StartPosition = FormStartPosition.CenterParent,
            MaximizeBox = false,
            MinimizeBox = false
        };
        var fields = EmailFields();
        var host = new TextBox { Text = settings.SmtpHost };
        var port = new NumericUpDown { Minimum = 1, Maximum = 65535, Value = Math.Clamp(settings.SmtpPort, 1, 65535) };
        var username = new TextBox { Text = settings.SmtpUsername };
        var password = new TextBox { Text = settings.GetSmtpPassword(), UseSystemPasswordChar = true };
        var from = new TextBox { Text = settings.SmtpFrom };
        AddEmailField(fields, "SMTP host (STARTTLS)", host);
        AddEmailField(fields, "Port", port);
        AddEmailField(fields, "Login name", username);
        AddEmailField(fields, "Password", password);
        AddEmailField(fields, "Send email as", from);
        dialog.Controls.Add(fields);

        var save = new Button { Text = "Save SMTP settings", AutoSize = true };
        var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel, AutoSize = true };
        AddEmailField(fields, "", EmailButtons(save, cancel));
        dialog.AcceptButton = save;
        dialog.CancelButton = cancel;
        save.Click += (_, _) =>
        {
            bool clear = string.IsNullOrWhiteSpace(host.Text) && string.IsNullOrWhiteSpace(username.Text)
                && password.Text.Length == 0 && string.IsNullOrWhiteSpace(from.Text);
            if (!clear && (Uri.CheckHostName(host.Text.Trim()) == UriHostNameType.Unknown
                || string.IsNullOrWhiteSpace(username.Text) || password.Text.Length == 0
                || !System.Net.Mail.MailAddress.TryCreate(from.Text.Trim(), out _)))
            {
                MessageBox.Show(dialog, "Enter a valid SMTP host, login name, password, and sender address.",
                    dialog.Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            try
            {
                settings.SetSmtpPassword(password.Text);
                settings.SmtpHost = host.Text.Trim();
                settings.SmtpPort = (int)port.Value;
                settings.SmtpUsername = username.Text.Trim();
                settings.SmtpFrom = clear ? "" : new System.Net.Mail.MailAddress(from.Text.Trim()).Address;
                if (SaveSettings())
                    dialog.DialogResult = DialogResult.OK;
            }
            catch (Exception ex)
            {
                MessageBox.Show(dialog, ex.Message, dialog.Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        };
        dialog.ShowDialog(this);
        return Task.CompletedTask;
    }

    async Task<JsonElement> EmailApi(string method, string route, string? json = null)
    {
        JsonElement result = default;
        await Request(method, route, json, root => result = root.Clone());
        return result;
    }

    Task<JsonElement> EmailAttempt(string route, string action, string attempt, string? digest = null) =>
        EmailApi("POST", route + "/email-attempt", JsonSerializer.Serialize(new
        {
            action,
            attempt,
            body_sha256 = digest
        }));

    async Task DraftReportEmail(string id)
    {
        await RunEmailWorkflow(async () =>
        {
            var route = "reports/" + id;
            var report = await EmailApi("GET", route);
            if (report.GetProperty("ReportStatus").GetString() != "Approved")
                throw new InvalidOperationException("Approve this report before drafting its email.");
            if (PendingEmailAttempt(report) != null)
                throw new InvalidOperationException("This report has an open email attempt. Use Resolve email attempt.");

            ShowRecipient(report);
            CaptureReport(report);
            var contact = AbuseContactLookup.Find(report);
            if (contact.Addresses.Length == 0)
                throw new InvalidOperationException("No abuse email address was resolved for this report.");
            var body = report.GetProperty("ReportBody").GetString();
            if (string.IsNullOrWhiteSpace(body))
                throw new InvalidOperationException("The report has no email body. Review the report details.");

            var password = settings.GetSmtpPassword();
            if (string.IsNullOrWhiteSpace(settings.SmtpHost) || string.IsNullOrWhiteSpace(settings.SmtpUsername)
                || password.Length == 0 || !MailboxAddress.TryParse(settings.SmtpFrom, out var sender))
                throw new InvalidOperationException("Configure SMTP settings under Settings & Diagnostics first.");

            var subject = "Abuse report for " + report.GetProperty("ClientIP").GetString();
            var selected = PreviewEmail(id, sender.Address, subject, body, contact);
            if (selected == null)
            {
                message.Text = "Email draft closed.";
                return;
            }

            string attempt = Guid.NewGuid().ToString("N");
            var mail = new MimeMessage { Subject = subject, MessageId = $"{attempt}@{sender.Domain}" };
            mail.From.Add(sender);
            mail.To.Add(MailboxAddress.Parse(selected));
            mail.Body = new TextPart("plain") { Text = body };

            using var smtp = new SmtpClient { Timeout = 30000 };
            message.Text = $"Connecting to {settings.SmtpHost} with STARTTLS…";
            using (var connectionTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(30)))
            {
                await smtp.ConnectAsync(settings.SmtpHost, settings.SmtpPort, SecureSocketOptions.StartTls, connectionTimeout.Token);
                await smtp.AuthenticateAsync(settings.SmtpUsername, password, connectionTimeout.Token);
            }

            string digest = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(body)));
            await EmailAttempt(route, "reserve", attempt, digest);
            message.Text = $"Sending report #{id}…";
            try
            {
                using var sendTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
                await smtp.SendAsync(new SmtpSendRequest(mail), sendTimeout.Token);
            }
            catch (SmtpCommandException ex) when ((int)ex.StatusCode is >= 400 and < 600)
            {
                try
                {
                    await EmailAttempt(route, "release", attempt);
                }
                catch (Exception releaseError)
                {
                    throw new InvalidOperationException($"SMTP rejected report #{id}. Resolve email attempt before retrying. {releaseError.Message}");
                }
                throw new InvalidOperationException($"SMTP rejected report #{id}. It remains Approved. {ex.Message}");
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException($"SMTP acceptance is unknown for report #{id}. Use Resolve email attempt after checking the SMTP logs for {mail.MessageId}. {ex.Message}");
            }

            JsonElement submitted;
            try
            {
                submitted = await EmailAttempt(route, "complete", attempt);
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException($"SMTP accepted report #{id}, but CFAM could not confirm Submitted. Use Resolve email attempt. Message ID {mail.MessageId}. {ex.Message}");
            }
            ShowEmailSubmission(id, submitted);
        });
    }

    async Task ResolveReportEmail(string id)
    {
        await RunEmailWorkflow(async () =>
        {
            var route = "reports/" + id;
            var report = await EmailApi("GET", route);
            var attempt = PendingEmailAttempt(report);
            if (attempt == null)
                throw new InvalidOperationException("This report has no unresolved email attempt.");

            using var dialog = new Form
            {
                Text = $"Resolve email attempt for report #{id}",
                ClientSize = new Size(600, 155),
                StartPosition = FormStartPosition.CenterParent,
                FormBorderStyle = FormBorderStyle.FixedDialog,
                MaximizeBox = false,
                MinimizeBox = false
            };
            var result = new FlowLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(12) };
            result.Controls.Add(new Label
            {
                Text = "After the original send has finished, check the SMTP server logs for this Message-ID prefix. "
                    + "Record whether the server accepted the message.",
                MaximumSize = new Size(565, 0),
                AutoSize = true
            });
            result.Controls.Add(new TextBox { Text = attempt, ReadOnly = true, Width = 565 });
            var accepted = new Button { Text = "Accepted — mark Submitted", DialogResult = DialogResult.Yes, AutoSize = true };
            var rejected = new Button { Text = "Not accepted — allow retry", DialogResult = DialogResult.No, AutoSize = true };
            var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel, AutoSize = true };
            result.Controls.AddRange(new Control[] { accepted, rejected, cancel });
            dialog.CancelButton = cancel;
            dialog.Controls.Add(result);
            switch (dialog.ShowDialog(this))
            {
                case DialogResult.Yes:
                    ShowEmailSubmission(id, await EmailAttempt(route, "complete", attempt));
                    break;
                case DialogResult.No:
                    await EmailAttempt(route, "release", attempt);
                    message.Text = $"Report #{id} remains Approved and can be emailed again.";
                    break;
                default:
                    message.Text = "Email attempt left open.";
                    break;
            }
        });
    }

    static string? PendingEmailAttempt(JsonElement report)
    {
        var reference = report.GetProperty("ExternalReference").GetString();
        return reference != null && reference.StartsWith(PendingEmailPrefix, StringComparison.Ordinal)
            ? reference[PendingEmailPrefix.Length..] : null;
    }

    async Task RunEmailWorkflow(Func<Task> run)
    {
        busy = true;
        tabs.Enabled = false;
        try
        {
            await run();
        }
        finally
        {
            busy = false;
            tabs.Enabled = true;
        }
    }

    void ShowEmailSubmission(string id, JsonElement submitted)
    {
        string status = submitted.GetProperty("ReportStatus").GetString()!;
        if (reportView.Grid.Columns.Contains("ReportID") && reportView.Grid.Columns.Contains("ReportStatus"))
        {
            foreach (DataGridViewRow row in reportView.Grid.Rows)
            {
                if (Convert.ToString(row.Cells["ReportID"].Value) == id)
                    row.Cells["ReportStatus"].Value = status;
            }
        }
        CaptureReport(submitted);
        message.Text = $"Report #{id} marked {status}.";
    }

    string? PreviewEmail(string id, string from, string subject, string body, AbuseContactLookup.Result contact)
    {
        using var dialog = new Form
        {
            Text = $"Email draft for report #{id}",
            ClientSize = new Size(820, 610),
            MinimumSize = new Size(650, 430),
            StartPosition = FormStartPosition.CenterParent
        };
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(12), ColumnCount = 1, RowCount = 3 };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var headers = EmailFields();
        var recipients = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
        recipients.Items.AddRange(contact.Addresses);
        if (contact.Addresses.Length == 1)
            recipients.SelectedIndex = 0;
        AddEmailField(headers, "From", new TextBox { Text = from, ReadOnly = true });
        AddEmailField(headers, "To", recipients);
        AddEmailField(headers, "Contact", new Label { Text = $"{contact.Source} | {contact.Status} | {contact.Method}", AutoSize = true });
        AddEmailField(headers, "Subject", new TextBox { Text = subject, ReadOnly = true });
        layout.Controls.Add(headers);
        layout.Controls.Add(new TextBox
        {
            Text = body.ReplaceLineEndings(),
            ReadOnly = true,
            Multiline = true,
            Dock = DockStyle.Fill,
            ScrollBars = ScrollBars.Vertical
        });
        var send = new Button { Text = "Approve and send", DialogResult = DialogResult.OK, AutoSize = true, Enabled = recipients.SelectedIndex >= 0 };
        var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel, AutoSize = true };
        recipients.SelectedIndexChanged += (_, _) => send.Enabled = recipients.SelectedIndex >= 0;
        layout.Controls.Add(EmailButtons(send, cancel));
        dialog.CancelButton = cancel;
        dialog.Controls.Add(layout);
        return dialog.ShowDialog(this) == DialogResult.OK ? (string?)recipients.SelectedItem : null;
    }

    static TableLayoutPanel EmailFields()
    {
        var fields = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 2 };
        fields.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        fields.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        return fields;
    }

    static void AddEmailField(TableLayoutPanel fields, string label, Control control)
    {
        int row = fields.RowCount++;
        fields.Controls.Add(new Label { Text = label, AutoSize = true, Anchor = AnchorStyles.Left }, 0, row);
        control.Dock = DockStyle.Fill;
        fields.Controls.Add(control, 1, row);
    }

    static FlowLayoutPanel EmailButtons(Button primary, Button cancel)
    {
        var buttons = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            FlowDirection = FlowDirection.RightToLeft
        };
        buttons.Controls.Add(primary);
        buttons.Controls.Add(cancel);
        return buttons;
    }
}
