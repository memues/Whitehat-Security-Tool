// SPDX-License-Identifier: MIT
using WhitehatSecurity.Core;

namespace WhitehatSecurity.Ui;

/// <summary>Review saved protections independently of the live process or connection list.</summary>
internal sealed class ActivityRecoveryForm : Form
{
    private readonly bool _connections;
    private readonly Func<Entry[]> _read;
    private readonly DashboardList _list = new()
    {
        Name = "RecoveryList", SeverityColumn = -1, EmptyMessage = "Loading…"
    };
    private readonly Button _refresh = new() { Name = "RecoveryRefresh", Text = "Refresh" };
    private readonly Button _action = new() { Name = "RecoveryAction", Enabled = false };
    private readonly Button _close = new() { Name = "RecoveryClose", Text = "Close" };
    private readonly Label _count = new() { TextAlign = ContentAlignment.MiddleRight, ForeColor = Theme.TextDim };
    private readonly Label _selection = new() { Font = Theme.Semibold(10.5f), UseMnemonic = false, AutoEllipsis = true };
    private readonly TextBox _details = DetailBox("RecoveryDetails", "Original path");
    private readonly TextBox _identity = DetailBox("RecoveryIdentity", "Record details");
    private bool _busy;
    private bool _acting;
    private bool _sizing;

    private sealed record Entry(string Path, string Info, ConnectionBlock? Block, QuarantineRecord? File)
    {
        public string Name => System.IO.Path.GetFileName(Path);
        public ListViewItem CreateItem() => new(new[] { Name, Info, Path }) { Tag = this, ToolTipText = Path };
    }

    public ActivityRecoveryForm(bool connections) : this(connections,
        connections ? () => FromBlocks(ConnectionBlock.Snapshot()) : () => FromFiles(ProcessQuarantine.Snapshot())) { }

    internal ActivityRecoveryForm(Func<ConnectionBlock[]> snapshot) : this(true, () => FromBlocks(snapshot())) { }
    internal ActivityRecoveryForm(Func<QuarantineRecord[]> snapshot) : this(false, () => FromFiles(snapshot())) { }

    private static Entry[] FromBlocks(ConnectionBlock[] blocks) =>
        blocks.OrderBy(b => b.Path, StringComparer.OrdinalIgnoreCase).ThenBy(b => b.Address.ToString())
              .Select(b => new Entry(b.Path, b.Address.ToString(), b, null)).ToArray();

    private static Entry[] FromFiles(QuarantineRecord[] files) =>
        files.OrderByDescending(f => f.CreatedUtc)
             .Select(f => new Entry(f.OriginalPath, f.CreatedUtc.ToLocalTime().ToString("g"), null, f)).ToArray();

    private static TextBox DetailBox(string name, string accessibleName) => new()
    {
        Name = name, AccessibleName = accessibleName, ReadOnly = true, BorderStyle = BorderStyle.None,
        BackColor = Theme.Card, ForeColor = Theme.BodyText
    };

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        Theme.ApplyDarkCaption(this);
    }

    private ActivityRecoveryForm(bool connections, Func<Entry[]> read)
    {
        _connections = connections;
        _read = read;
        string title = connections ? "Blocked connections" : "Quarantine";
        Text = $"{title}  ·  {Installer.ProductName}";
        Icon = TrayApplicationContext.ShieldIcon;
        BackColor = Theme.Bg;
        ForeColor = Theme.TextMain;
        Font = Theme.Body();
        StartPosition = FormStartPosition.CenterParent;
        MinimumSize = new Size(690, 430);
        Size = new Size(900, 560);
        WindowFit.KeepOnScreen(this);

        var heading = new Label
        {
            Text = title, Font = Theme.PageTitle(), TextAlign = ContentAlignment.MiddleLeft, AutoEllipsis = true
        };
        var hint = new Label
        {
            ForeColor = Theme.BodyText, AutoEllipsis = true,
            Text = connections ? "Remove one Whitehat rule. Other Windows Firewall rules still apply."
                : "Restore only files you trust. Restored files return to their original location."
        };
        _list.AccessibleName = title;
        _list.Columns.Add(connections ? "Application" : "File");
        _list.Columns.Add(connections ? "Remote IP" : "Quarantined");
        _list.Columns.Add(connections ? "Executable path" : "Original path");
        _action.Text = connections ? "Remove block" : "Restore file";
        foreach (var button in new[] { _refresh, _action, _close }) Theme.StyleButton(button);
        _action.ForeColor = Theme.Accent;
        CancelButton = _close;
        var review = new SurfacePanel();
        review.Controls.AddRange([_selection, _details, _identity, _action, _close]);
        Controls.AddRange([heading, hint, _count, _refresh, _list, review]);

        void Arrange()
        {
            int margin = ClientSize.Width < 740 ? 14 : 22;
            int width = Math.Max(300, ClientSize.Width - 2 * margin);
            int right = margin + width;
            _count.Visible = width >= 540;
            _refresh.SetBounds(right - 100, 17, 100, 34);
            _count.SetBounds(_refresh.Left - 162, 17, 148, 34);
            heading.SetBounds(margin, 10, width - (width >= 540 ? 274 : 112), 46);
            hint.SetBounds(margin, 61, width, 22);
            int footer = Math.Max(165, ClientSize.Height - margin - 136);
            _list.SetBounds(margin, 94, width, footer - 106);
            review.SetBounds(margin, footer, width, 136);
            _selection.SetBounds(14, 10, width - 28, 23);
            _details.SetBounds(16, 34, width - 32, 20);
            _identity.SetBounds(16, 56, width - 32, 20);
            _action.SetBounds(16, 88, 138, 34);
            _close.SetBounds(width - 106, 88, 90, 34);
        }
        ClientSizeChanged += (_, _) => Arrange();
        _list.ClientSizeChanged += (_, _) => SizeColumns();
        _list.SelectedIndexChanged += (_, _) => UpdateSelection();
        _refresh.Click += async (_, _) => await LoadSnapshotAsync();
        _action.Click += async (_, _) => await RecoverAsync();
        _close.Click += (_, _) => Close();
        FormClosing += (_, e) =>
        {
            if (_acting && e.CloseReason == CloseReason.UserClosing) e.Cancel = true;
        };
        Shown += async (_, _) => await LoadSnapshotAsync();
        Arrange();
        UpdateSelection();
        ActiveControl = _close;
    }

    protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
    {
        if (keyData == Keys.F5) { _refresh.PerformClick(); return true; }
        return base.ProcessCmdKey(ref msg, keyData);
    }

    private void SizeColumns()
    {
        if (_sizing || _list.ClientSize.Width <= 0) return;
        _sizing = true;
        try
        {
            int width = Math.Max(525, _list.ClientSize.Width);
            int name = Math.Clamp(width / 4, 140, 240);
            int info = _connections ? 148 : 182;
            int[] widths = [name, info, width - name - info];
            for (int i = 0; i < widths.Length; i++)
                if (_list.Columns[i].Width != widths[i]) _list.Columns[i].Width = widths[i];
        }
        finally { _sizing = false; }
    }

    private Entry? Selected => _list.SelectedItems.Count == 1 ? _list.SelectedItems[0].Tag as Entry : null;

    private void UpdateSelection()
    {
        var row = Selected;
        _action.Enabled = !_busy && row is not null;
        _selection.Text = row is null ? (_connections ? "Select a block" : "Select a file")
            : $"{row.Name}   ·   {row.Info}";
        _details.Text = row?.Path ?? "";
        _identity.Text = row?.File is { } file ? $"SHA-256   {file.Sha256}"
            : row?.Block is { } block ? $"Block ID   {block.Id}" : "";
        _details.SelectionStart = _identity.SelectionStart = 0;
    }

    private void SetBusy(bool busy)
    {
        _busy = busy;
        _refresh.Enabled = _list.Enabled = !busy;
        _close.Enabled = !_acting;
        UpdateSelection();
    }

    private async Task LoadSnapshotAsync()
    {
        if (_busy || IsDisposed || Disposing) return;
        SetBusy(true);
        // Never reuse a previous selection, including after a failed refresh.
        _list.Items.Clear();
        _list.EmptyMessage = "Loading…";
        _count.Text = "Refreshing…";
        try
        {
            var rows = await Task.Run(_read);
            if (IsDisposed || Disposing) return;
            _list.Items.AddRange(rows.Select(row => row.CreateItem()).ToArray());
            _list.EmptyMessage = _connections ? "No blocked connections." : "No files in quarantine.";
            _count.Text = rows.Length == 1 ? "1 item" : $"{rows.Length:N0} items";
            SizeColumns();
        }
        catch (Exception)
        {
            if (IsDisposed || Disposing) return;
            _list.Items.Clear();
            _list.EmptyMessage = "Could not load the list. Try refreshing.";
            _count.Text = "Refresh failed";
        }
        SetBusy(false);
    }

    private async Task RecoverAsync()
    {
        if (_busy || Selected is not { } row) return;
        _acting = true;
        SetBusy(true);
        try
        {
            if (row.Block is { } block)
                await ActivityActions.UnblockAsync(this, block);
            else if (row.File is { } file)
                await ActivityActions.RestoreAsync(this, file);
        }
        finally
        {
            _acting = _busy = false;
            await LoadSnapshotAsync();
        }
    }
}
