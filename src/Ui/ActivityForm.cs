// SPDX-License-Identifier: MIT
using WhitehatSecurity.Core;

namespace WhitehatSecurity.Ui;

/// <summary>Review a point-in-time process or TCP table before acting on one selected row.</summary>
internal sealed class ActivityForm : Form
{
    private readonly bool _connections;
    private readonly Func<Row[]> _read;
    private readonly TextBox _search = new() { Name = "ActivitySearch" };
    private readonly DashboardList _list = new()
    {
        Name = "ActivityList", SeverityColumn = -1, EmptyMessage = "Loading…"
    };
    private readonly Button _refresh = new() { Name = "ActivityRefresh", Text = "Refresh" };
    private readonly Button _recovery = new() { Name = "ActivityRecovery" };
    private readonly Button _action = new() { Name = "ActivityAction", Enabled = false };
    private readonly Button _persistent = new() { Name = "ActivityPersistentAction", Enabled = false };
    private readonly Button _close = new() { Name = "ActivityClose", Text = "Close" };
    private readonly Label _count = new() { TextAlign = ContentAlignment.MiddleRight };
    private readonly Label _selection = new() { Font = Theme.Semibold(10.5f), UseMnemonic = false, AutoEllipsis = true };
    private readonly TextBox _details = new()
    {
        Name = "ActivityDetails", AccessibleName = "Selection details", ReadOnly = true,
        BackColor = Theme.Card, ForeColor = Theme.BodyText, BorderStyle = BorderStyle.None,
    };
    private readonly Label _status = new() { Name = "ActivityStatus", UseMnemonic = false, AutoEllipsis = true };
    private readonly Label _persistentStatus = new() { Name = "ActivityPersistentStatus", UseMnemonic = false, AutoEllipsis = true };
    private Row[] _rows = [];
    private bool _busy;
    private bool _acting;
    private bool _sizing;
    private bool _failed;
    private DateTime _updated;

    // The visible list may change order, and Windows reuses process IDs.
    // Never carry a selection across snapshots using an index or PID alone.
    private sealed record Row(DesktopProcess Process, ConnectionReview? Connection)
    {
        public string? Restriction => Connection is null ? Process.Restriction : Connection.Restriction;
        public string? PersistentRestriction => Connection is null
            ? ProcessQuarantine.Restriction(Process) : ConnectionBlock.Restriction(Connection);
        public string Detail => Connection is { } c
            ? $"{c.Local}  →  {c.Remote}   ·   {c.State}"
            : string.IsNullOrWhiteSpace(Process.Path) ? "Path unavailable" : Process.Path;

        public bool SameIdentity(Row other) =>
            ReferenceEquals(this, other) ||
            (Process.Pid == other.Process.Pid && Process.StartedUtcTicks > 0 &&
             Process.StartedUtcTicks == other.Process.StartedUtcTicks &&
             Process.Name == other.Process.Name && Process.Path == other.Process.Path &&
             Equals(Connection?.Local, other.Connection?.Local) &&
             Equals(Connection?.Remote, other.Connection?.Remote) &&
             Connection?.IsIPv6 == other.Connection?.IsIPv6 &&
             Connection?.State == other.Connection?.State && Restriction == other.Restriction);

        public bool Matches(string text) =>
            text.Length == 0 || Process.Name.Contains(text, StringComparison.OrdinalIgnoreCase) ||
            Process.Pid.ToString().Contains(text, StringComparison.Ordinal) ||
            Process.Path.Contains(text, StringComparison.OrdinalIgnoreCase) ||
            (Connection is not null && Detail.Contains(text, StringComparison.OrdinalIgnoreCase));

        public ListViewItem CreateItem()
        {
            var item = new ListViewItem(Process.Name) { Tag = this, ToolTipText = Detail };
            item.SubItems.Add(Process.Pid.ToString());
            if (Connection is { } c)
            {
                item.SubItems.Add(c.Local.ToString());
                item.SubItems.Add(c.Remote.ToString());
                item.SubItems.Add(c.State);
            }
            else
            {
                item.SubItems.Add(Process.WorkingSetBytes < 0 ? "Unavailable" : $"{Process.WorkingSetBytes / 1048576d:N1} MB");
                item.SubItems.Add(Detail);
            }
            return item;
        }
    }

    public ActivityForm(bool connections) : this(connections,
        connections ? () => FromConnections(ConnectionReview.Snapshot()) : () => FromProcesses(DesktopProcess.Snapshot())) { }

    internal ActivityForm(Func<DesktopProcess[]> snapshot) : this(false, () => FromProcesses(snapshot())) { }
    internal ActivityForm(Func<ConnectionReview[]> snapshot) : this(true, () => FromConnections(snapshot())) { }

    private static Row[] FromConnections(ConnectionReview[] items) =>
        items.Select(c => new Row(c.Owner, c)).ToArray();
    private static Row[] FromProcesses(DesktopProcess[] items) =>
        items.Select(p => new Row(p, null)).ToArray();

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        Theme.ApplyDarkCaption(this);
    }

    private ActivityForm(bool connections, Func<Row[]> read)
    {
        _connections = connections;
        _read = read;
        var title = connections ? "TCP connections" : "Running processes";
        Text = $"{title}  ·  {Installer.ProductName}";
        Icon = TrayApplicationContext.ShieldIcon;
        BackColor = Theme.Bg;
        ForeColor = Theme.TextMain;
        Font = Theme.Body();
        StartPosition = FormStartPosition.CenterParent;
        MinimumSize = new Size(730, 460);
        Size = new Size(1020, 680);
        WindowFit.KeepOnScreen(this);

        var heading = new Label
        {
            Text = title, Font = Theme.PageTitle(), AutoEllipsis = true,
            TextAlign = ContentAlignment.MiddleLeft,
        };
        _count.Font = Theme.Body();
        _count.ForeColor = Theme.TextDim;
        var searchBox = Theme.SearchBox(_search, connections
            ? "Search by process, PID, address or state" : "Search by process, PID or path");
        _list.AccessibleName = title;
        string[] columns = connections
            ? ["Process", "PID", "Local endpoint", "Remote endpoint", "State"]
            : ["Process", "PID", "Working set", "Executable path"];
        foreach (var label in columns) _list.Columns.Add(label);
        _action.Text = connections ? "Disconnect" : "End process";
        _persistent.Text = connections ? "Disconnect && block" : "End && quarantine";
        _recovery.Text = connections ? "Blocked connections" : "Quarantine";
        foreach (var button in new[] { _refresh, _recovery, _action, _persistent, _close }) Theme.StyleButton(button);
        _recovery.ForeColor = Theme.Accent;
        _action.ForeColor = Theme.Red;
        _persistent.ForeColor = Theme.Red;
        CancelButton = _close;
        var review = new SurfacePanel();
        review.Controls.AddRange([_selection, _details, _status, _persistentStatus, _action, _persistent, _close]);
        Controls.AddRange([heading, _count, searchBox, _refresh, _recovery, _list, review]);

        void Arrange()
        {
            int margin = ClientSize.Width < 740 ? 14 : 22;
            int width = Math.Max(300, ClientSize.Width - 2 * margin);
            int right = margin + width;
            int countWidth = width >= 580 ? 250 : 0;
            _count.Visible = countWidth > 0;
            heading.SetBounds(margin, 10, width - countWidth, 46);
            _count.SetBounds(right - countWidth, 10, countWidth, 46);
            int recoveryWidth = connections ? 166 : 122;
            _recovery.SetBounds(right - recoveryWidth, 67, recoveryWidth, 34);
            _refresh.SetBounds(_recovery.Left - 110, 67, 100, 34);
            searchBox.SetBounds(margin, 67, _refresh.Left - margin - 10, 34);
            int footer = Math.Max(178, ClientSize.Height - margin - 154);
            _list.SetBounds(margin, 115, width, footer - 127);
            review.SetBounds(margin, footer, width, 154);
            _selection.SetBounds(14, 10, width - 28, 23);
            _details.SetBounds(16, 34, width - 32, 20);
            _status.SetBounds(14, 56, width - 28, 21);
            _persistentStatus.SetBounds(14, 77, width - 28, 21);
            _action.SetBounds(16, 106, 122, 34);
            _persistent.SetBounds(_action.Right + 10, 106, 166, 34);
            _close.SetBounds(width - 106, 106, 90, 34);
        }
        ClientSizeChanged += (_, _) => Arrange();
        _list.ClientSizeChanged += (_, _) => SizeColumns();
        _search.TextChanged += (_, _) => Filter();
        _list.SelectedIndexChanged += (_, _) => UpdateSelection();
        _refresh.Click += async (_, _) => await LoadSnapshotAsync();
        _recovery.Click += async (_, _) =>
        {
            using var dialog = new ActivityRecoveryForm(_connections);
            dialog.ShowDialog(this);
            await LoadSnapshotAsync();
        };
        _action.Click += async (_, _) => await ActAsync(persistent: false);
        _persistent.Click += async (_, _) => await ActAsync(persistent: true);
        _close.Click += (_, _) => Close();
        FormClosing += (_, e) =>
        {
            if (_acting && e.CloseReason == CloseReason.UserClosing) e.Cancel = true;
        };
        Shown += async (_, _) => await LoadSnapshotAsync();
        Arrange();
        UpdateSelection();
        ActiveControl = _search;
    }

    private void SizeColumns()
    {
        if (_sizing || _list.ClientSize.Width <= 0) return;
        _sizing = true;
        try
        {
            int width = Math.Max(628, _list.ClientSize.Width);
            int name = Math.Clamp(width / 4, 140, 260);
            int remaining = width - name - 74;
            int endpoint = (remaining - 105) / 2;
            int[] widths = _connections
                ? [name, 74, endpoint, remaining - endpoint - 105, 105]
                : [name, 74, 125, remaining - 125];
            for (int i = 0; i < widths.Length; i++)
                if (_list.Columns[i].Width != widths[i]) _list.Columns[i].Width = widths[i];
        }
        finally { _sizing = false; }
    }

    protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
    {
        if (keyData == Keys.F5) { _refresh.PerformClick(); return true; }
        if (keyData == (Keys.Control | Keys.F)) { _search.Focus(); _search.SelectAll(); return true; }
        return base.ProcessCmdKey(ref msg, keyData);
    }

    private Row? Selected => _list.SelectedItems.Count == 1 ? _list.SelectedItems[0].Tag as Row : null;

    private void Filter()
    {
        var previous = Selected;
        var query = _search.Text.Trim();
        var items = _rows.Where(r => r.Matches(query)).Select(r => r.CreateItem()).ToArray();
        _list.BeginUpdate();
        try
        {
            _list.Items.Clear();
            _list.Items.AddRange(items);
            _list.EmptyMessage = _failed ? "Could not load the list. Try refreshing."
                : _rows.Length > 0 ? "No matches. Try another search."
                : _connections ? "No TCP connections found." : "No processes found.";
        }
        finally { _list.EndUpdate(); }
        SizeColumns();
        if (previous is not null)
        {
            var matches = items.Where(item => item.Tag is Row row && row.SameIdentity(previous)).Take(2).ToArray();
            if (matches is [var match])
            {
                match.Selected = true;
                match.EnsureVisible();
            }
        }
        _count.Text = _failed ? "Refresh failed" : $"{items.Length:N0} of {_rows.Length:N0}   ·   Updated {_updated:HH:mm:ss}";
        UpdateSelection();
    }

    private void UpdateSelection()
    {
        var row = Selected;
        var restriction = row?.PersistentRestriction;
        _action.Enabled = !_busy && row is { Restriction: null };
        _persistent.Enabled = !_busy && row is not null && restriction is null;
        _selection.Text = row is null
            ? (_connections ? "Select a connection" : "Select a process")
            : $"{row.Process.Name}   ·   PID {row.Process.Pid}";
        _details.Text = row?.Detail ?? (_connections
            ? "Use Blocked connections to review and remove existing blocks."
            : "Open Quarantine to review and restore files.");
        _details.SelectionStart = 0;
        _status.ForeColor = row?.Restriction is null ? Theme.TextDim : Theme.Orange;
        _status.Text = row?.Restriction ?? (_connections
            ? "Disconnect requires administrator approval. The app can reconnect."
            : "Ending a process may discard unsaved work. The app can restart.");
        _persistentStatus.ForeColor = restriction is null ? Theme.TextDim : Theme.Orange;
        _persistentStatus.Text = restriction is null
            ? (_connections ? "Block prevents future outbound TCP connections to this IP from this app."
                : "Quarantine prevents relaunch from this file until restored.")
            : restriction == row?.Restriction ? "Both actions are unavailable."
            : (_connections ? "Block unavailable. " : "Quarantine unavailable. ") + restriction;
    }

    private void SetBusy(bool busy)
    {
        _busy = busy;
        _refresh.Enabled = _recovery.Enabled = _search.Enabled = _list.Enabled = !busy;
        _close.Enabled = !_acting;
        UpdateSelection();
    }

    private async Task LoadSnapshotAsync()
    {
        if (_busy || IsDisposed || Disposing) return;
        SetBusy(true);
        _count.Text = "Refreshing…";
        try
        {
            var snapshot = await Task.Run(() => _read()
                .OrderBy(r => r.Process.Name, StringComparer.OrdinalIgnoreCase)
                .ThenBy(r => r.Process.Pid).ToArray());
            if (IsDisposed || Disposing) return;
            _rows = snapshot;
            _failed = false;
            _updated = DateTime.Now;
        }
        catch (Exception)
        {
            // Discard stale data so it cannot be used after a failed refresh.
            _rows = [];
            _failed = true;
        }
        if (IsDisposed || Disposing) return;
        Filter();
        SetBusy(false);
    }

    private async Task ActAsync(bool persistent)
    {
        if (_busy || Selected is not { } row) return;
        if ((persistent ? row.PersistentRestriction : row.Restriction) is not null) return;
        _acting = true;
        SetBusy(true);
        try
        {
            if (row.Connection is { } connection)
            {
                if (persistent) await ActivityActions.BlockAsync(this, connection);
                else await ActivityActions.DisconnectAsync(this, connection);
            }
            else if (persistent)
                await ActivityActions.QuarantineAsync(this, row.Process);
            else
                await ActivityActions.EndAsync(this, row.Process);
        }
        finally
        {
            _acting = false;
            if (!IsDisposed && !Disposing)
            {
                _busy = false;
                await LoadSnapshotAsync();
            }
        }
    }
}
