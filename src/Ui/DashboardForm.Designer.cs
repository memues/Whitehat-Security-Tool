// SPDX-License-Identifier: MIT
// Main window, navigation and overview. Each tool page lives in a separate partial.
#nullable enable
using System.Runtime.InteropServices;
using WhitehatSecurity.Core;

namespace WhitehatSecurity.Ui;

public sealed partial class DashboardForm
{
    private readonly Panel _sidebar = new() { Dock = DockStyle.Left, Width = 206, BackColor = Theme.Sidebar };
    private readonly Panel _content = new() { Dock = DockStyle.Fill, Padding = new Padding(26, 20, 26, 22) };
    private readonly Dictionary<string, NavButton> _navButtons = new();
    private readonly Label _monitoring = new();
    private readonly Label _checkedAt = new();
    private readonly Dictionary<string, Label> _postureIcons = new();

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        if (OperatingSystem.IsWindowsVersionAtLeast(10, 0, 19041))
        {
            const int UseImmersiveDarkMode = 20;
            int dark = 1;
            DwmSetWindowAttribute(Handle, UseImmersiveDarkMode, ref dark, sizeof(int));
        }
    }

    private void InitializeComponent()
    {
        SuspendLayout();
        Text = Installer.ProductName;
        Icon = TrayApplicationContext.ShieldIcon;
        Size = new Size(1160, 760);
        MinimumSize = new Size(960, 600);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Theme.Bg;
        ForeColor = Theme.TextMain;
        Font = Theme.Body();
        WindowFit.KeepOnScreen(this);

        // Keep keyboard focus and tab order native to Windows, including in
        // high-contrast mode. The tab IDs are also used by tray shortcuts.
        _sidebar.TabIndex = 0;
        _content.TabIndex = 1;
        _content.BackColor = Theme.Bg;
        Controls.AddRange([_content, _sidebar]);
        var shield = Theme.Icon("\uEA18", Theme.Accent, 25);
        shield.Location = new Point(12, 25);
        _sidebar.Controls.Add(shield);
        AddText(_sidebar, "Whitehat", Theme.Semibold(15), Theme.TextMain, 60, 15);
        AddText(_sidebar, "Security Tool", Theme.Body(9.5f), Theme.TextDim, 61, 43);
        AddText(_sidebar, "MONITORING", Theme.Semibold(8), Theme.TextDim, 20, 95);
        AddNavButton("Status", "Overview", "\uE80F", 120);
        AddNavButton("Alerts", "Alerts", "\uEA8F", 168);
        AddNavButton("AI", "Behavioural scan", "\uE721", 216);
        AddText(_sidebar, "SYSTEM", Theme.Semibold(8), Theme.TextDim, 20, 291);
        AddNavButton("Settings", "Settings", "\uE713", 316);
        AddNavButton("Logs", "Log files", "\uE8A5", 364);
        AddNavButton("Console", "Console", "\uE756", 412);
        var version = AddText(_sidebar, $"Version {Installer.ProductVersion}", Theme.Body(9), Theme.TextDim, 20, 0);
        void ResizeRail()
        {
            version.Visible = _sidebar.Height >= 505;
            version.Top = Math.Max(465, _sidebar.Height - 42);
            _sidebar.AutoScroll = _sidebar.Height < 460;
        }
        _sidebar.Resize += (_, _) => ResizeRail();
        _sidebar.Paint += (_, e) =>
        {
            using var pen = new Pen(Theme.Border);
            int right = _sidebar.ClientSize.Width - 1;
            e.Graphics.DrawLine(pen, right, 0, right, _sidebar.Height);
            if (version.Visible)
                e.Graphics.DrawLine(pen, 22, version.Top - 17, right - 22, version.Top - 17);
        };
        _sidebar.SizeChanged += (_, _) => _sidebar.Invalidate();

        _navPages["Status"] = BuildStatusPage();
        _navPages["Alerts"] = BuildAlertsPage();
        _navPages["AI"] = BuildAiThreatsPage();
        _navPages["Settings"] = BuildSettingsPage();
        _navPages["Logs"] = BuildLogsPage();
        _navPages["Console"] = BuildConsolePage();
        foreach (var page in _navPages.Values)
        {
            page.Dock = DockStyle.Fill;
            page.Visible = false;
            _content.Controls.Add(page);
        }
        ShowPage("Status");
        ResumeLayout(true);
        ResizeRail();
    }

    private static Label AddText(Control parent, string text, Font font, Color color, int x, int y)
    {
        var label = new Label
        {
            Text = text, Font = font, ForeColor = color, Location = new Point(x, y),
            AutoSize = true, UseMnemonic = false,
        };
        parent.Controls.Add(label);
        return label;
    }

    private static void AddPageHeader(Control parent, string title, string subtitle)
    {
        AddText(parent, title, Theme.PageTitle(), Theme.TextMain, 0, 0);
        var label = AddText(parent, subtitle, Theme.Body(10), Theme.TextDim, 1, 43);
        label.AutoSize = false;
        label.AutoEllipsis = true;
        label.Height = 23;
        FitToParent(label, 0);
    }

    private void AddNavButton(string key, string label, string glyph, int top)
    {
        var btn = new NavButton(glyph)
        {
            Text = label, Tag = key, TabIndex = _navButtons.Count,
            Bounds = new Rectangle(12, top, _sidebar.Width - 24, 43),
        };
        btn.Click += (_, _) => ShowPage(key);
        _sidebar.Controls.Add(btn);
        _navButtons[key] = btn;
    }

    private sealed class NavButton : Button
    {
        private readonly string _glyph;
        private readonly Font _iconFont = Theme.Symbol(13);
        private bool _hover;
        public bool Selected { get; set; }

        public NavButton(string glyph)
        {
            _glyph = glyph;
            Font = Theme.NavBtn();
            FlatStyle = FlatStyle.Flat;
            BackColor = Theme.Sidebar;
            Cursor = Cursors.Hand;
            SetStyle(ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint, true);
        }

        protected override void OnMouseEnter(EventArgs e) { base.OnMouseEnter(e); _hover = true; Invalidate(); }
        protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e); _hover = false; Invalidate(); }

        protected override void OnPaint(PaintEventArgs e)
        {
            if (SystemInformation.HighContrast) { base.OnPaint(e); return; }
            var g = e.Graphics;
            g.Clear(Theme.Sidebar);
            g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
            if (Selected || _hover)
            {
                using var path = Theme.Rounded(new Rectangle(0, 0, Width - 1, Height - 1), 8);
                using var brush = new SolidBrush(Selected ? Theme.AccentDim : Theme.CardHover);
                g.FillPath(brush, path);
            }
            var textColor = Selected ? Theme.Accent : _hover ? Theme.TextMain : Theme.BodyText;
            const TextFormatFlags flags = TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix;
            TextRenderer.DrawText(g, _glyph, _iconFont, new Rectangle(9, 0, 27, Height), textColor, flags | TextFormatFlags.HorizontalCenter);
            TextRenderer.DrawText(g, Text, Font, new Rectangle(42, 0, Width - 45, Height), textColor, flags);
            if (Focused && ShowFocusCues)
                ControlPaint.DrawFocusRectangle(g, Rectangle.Inflate(ClientRectangle, -3, -3), Theme.Accent, Theme.Sidebar);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) _iconFont.Dispose();
            base.Dispose(disposing);
        }
    }

    private void ShowPage(string key)
    {
        if (key == "Logs" && _navPages.TryGetValue("Logs", out var previous))
        {
            _content.Controls.Remove(previous);
            previous.Dispose();
            var refreshed = BuildLogsPage();
            refreshed.Dock = DockStyle.Fill;
            _navPages["Logs"] = refreshed;
            _content.Controls.Add(refreshed);
        }
        foreach (var (k, page) in _navPages) page.Visible = k == key;
        foreach (var (k, btn) in _navButtons)
        {
            btn.Selected = k == key;
            btn.AccessibleDescription = btn.Selected ? "Current page" : null;
            btn.Invalidate();
        }
        if (_navButtons.TryGetValue(key, out var active) && active.CanSelect) active.Select();
    }

    public void OpenTab(string key)
    {
        if (_navPages.ContainsKey(key)) ShowPage(key);
    }

    private Panel BuildStatusPage()
    {
        var page = new Panel { BackColor = Theme.Bg, AutoScroll = true };
        var body = new Panel { Dock = DockStyle.Top, BackColor = Theme.Bg, Height = 462 };
        page.Controls.Add(body);
        AddPageHeader(body, "Overview",
            $"{Environment.MachineName}   ·   {Environment.UserName}   ·   {(Environment.Is64BitProcess ? "x64" : "x86")}   ·   Started at {Program.StartedAt:HH:mm:ss}");
        _monitoring.AutoSize = false;
        _monitoring.Font = Theme.Semibold(10);
        _monitoring.TextAlign = ContentAlignment.MiddleRight;
        _monitoring.Size = new Size(188, 28);
        body.Controls.Add(_monitoring);
        UpdateMonitorState();

        var cards = new[]
        {
            BuildStatCard(body, "Total alerts", "\uEA8F", Theme.Orange, out _alertCountValue),
            BuildStatCard(body, "Connections", "\uE774", Theme.AccentBlue, out _connCountValue),
            BuildStatCard(body, "Processes", "\uE9D9", Theme.Purple, out _procCountValue),
            BuildStatCard(body, "App uptime", "\uE823", Theme.Accent, out _uptimeValue),
        };
        AddText(body, "Security checks", Theme.SectionTitle(), Theme.TextMain, 0, 190);
        _checkedAt.Text = "Checking…";
        _checkedAt.TextAlign = ContentAlignment.MiddleRight;
        _checkedAt.Font = Theme.Body(9);
        _checkedAt.ForeColor = Theme.TextDim;
        _checkedAt.Size = new Size(192, 23);
        body.Controls.Add(_checkedAt);
        var checks = new SurfacePanel { Location = new Point(0, 225), Height = 120 };
        body.Controls.Add(checks);
        var keys = new[] { "Defender", "Firewall", "UAC", "RDP", "SecureBoot", "TPM", "HVCI", "BitLocker" };
        var names = new List<Label>();
        foreach (var key in keys)
        {
            var icon = Theme.Icon("\uE9CE", Theme.TextDim, 15);
            checks.Controls.Add(icon);
            _postureIcons[key] = icon;
            names.Add(AddText(checks, key == "SecureBoot" ? "Secure Boot" : key, Theme.Semibold(10), Theme.TextMain, 0, 0));
            _postureLabels[key] = AddText(checks, "Unknown", Theme.Body(9), Theme.TextDim, 0, 0);
            SetPosture(key, PostureState.Unknown);
        }
        checks.Paint += (_, e) =>
        {
            using var line = new Pen(Theme.Border);
            for (int i = 1; i < 4; i++)
            {
                int x = checks.Width * i / 4;
                e.Graphics.DrawLine(line, x, 14, x, checks.Height - 14);
            }
        };
        AddText(body, "Recent alerts", Theme.SectionTitle(), Theme.TextMain, 0, 364);
        var all = new Button
        {
            Text = "View all alerts", Font = Theme.Semibold(9.5f), ForeColor = Theme.Accent,
            TextAlign = ContentAlignment.MiddleRight, Cursor = Cursors.Hand, FlatStyle = FlatStyle.Flat,
            Size = new Size(124, 28),
        };
        all.FlatAppearance.BorderSize = 0;
        all.FlatAppearance.MouseOverBackColor = Theme.CardHover;
        all.Click += (_, _) => ShowPage("Alerts");
        body.Controls.Add(all);
        _recentList.AccessibleName = "Recent alerts. Open a row to see the alert details.";
        _recentList.Columns.Add("Time", 100);
        _recentList.Columns.Add("Severity", 97);
        _recentList.Columns.Add("Category", 146);
        _recentList.Columns.Add("Title", 250);
        _recentList.ItemActivate += (_, _) =>
        {
            if (_recentList.SelectedItems.Count == 0 || _recentList.SelectedItems[0].Tag is not Alert alert) return;
            _alertSearch.Clear();
            _alertCategoryFilter.SelectedIndex = _alertSeverityFilter.SelectedIndex = 0;
            ShowPage("Alerts");
            var item = _alertsList.Items.Cast<ListViewItem>().FirstOrDefault(x => ReferenceEquals(x.Tag, alert));
            if (item is null) return;
            item.Selected = item.Focused = true;
            item.EnsureVisible();
            _alertsList.Focus();
        };
        body.Controls.Add(_recentList);
        void LayoutOverview()
        {
            body.Height = Math.Max(470, page.ClientSize.Height);
            int width = body.ClientSize.Width;
            if (width < 400) return;
            _monitoring.Location = new Point(width - _monitoring.Width, 6);
            _checkedAt.Location = new Point(width - _checkedAt.Width, 193);
            all.Location = new Point(width - all.Width, 362);
            const int gap = 12;
            for (int i = 0; i < cards.Length; i++)
            {
                int left = i * (width + gap) / 4;
                cards[i].SetBounds(left, 77, (i + 1) * (width + gap) / 4 - left - gap, 93);
            }
            checks.Width = width;
            for (int i = 0; i < keys.Length; i++)
            {
                int left = width * (i % 4) / 4 + 13, top = 10 + i / 4 * 53;
                _postureIcons[keys[i]].Location = new Point(left, top + 9);
                names[i].Location = new Point(left + 34, top);
                _postureLabels[keys[i]].Location = new Point(left + 34, top + 23);
            }
            _recentList.SetBounds(0, 399, width, body.Height - 399);
            FitLastColumn(_recentList, 150);
        }
        page.Resize += (_, _) => LayoutOverview();
        body.Resize += (_, _) => LayoutOverview();
        _recentList.ClientSizeChanged += (_, _) => FitLastColumn(_recentList, 150);
        return page;
    }

    private void UpdateMonitorState()
    {
        bool running = _host.IsRunning;
        _monitoring.ForeColor = running ? Theme.Green : Theme.Orange;
        _monitoring.Text = running ? "●   Monitoring active" : "●   Monitoring stopped";
    }

    private static Panel BuildStatCard(Control parent, string title, string glyph, Color color, out Label value)
    {
        var card = new SurfacePanel();
        var icon = Theme.Icon(glyph, color, 13);
        icon.Location = new Point(12, 15);
        card.Controls.Add(icon);
        AddText(card, title, Theme.CardLabel(), Theme.BodyText, 40, 14);
        value = AddText(card, "—", Theme.CardValue(), Theme.TextMain, 11, 38);
        parent.Controls.Add(card);
        return card;
    }

    private static void FitLastColumn(ListView list, int minimum)
    {
        var last = list.Columns.Count - 1;
        if (last < 0) return;
        var taken = list.Columns.Cast<ColumnHeader>().Take(last).Sum(c => c.Width);
        int remaining = Math.Max(minimum, list.ClientSize.Width - taken);
        if (list.Columns[last].Width != remaining) list.Columns[last].Width = remaining;
    }

    /// <summary>
    /// The Security log is unreadable without elevation or membership of the
    /// local "Event Log Readers" group, and the program runs asInvoker. Say
    /// so on the checkbox rather than presenting a detection that cannot
    /// fire as if it were active.
    /// </summary>
    private static string SecurityEventsLabel() =>
        Engines.SecurityEventEngine.CanReadSecurityLog()
            ? "Security events"
            : "Security events  [UNAVAILABLE]";

    private static string SecurityEventsDescription() =>
        Engines.SecurityEventEngine.CanReadSecurityLog()
            ? "Remote logons, failed logins, new accounts"
            : "Live alerts need log access. For a one-time check, use Security log review.";

    /// <summary>
    /// Keeps a control's right (and optionally bottom) edge a fixed margin
    /// inside its parent, recomputed from the parent's real client size.
    ///
    /// Anchor does something subtly different: it preserves the gap that
    /// existed when the control was added. Every page here is built before
    /// its panel has reached its final size, so those gaps were wrong from
    /// the start and the control stayed wrong at every window size — the AI
    /// results list ended up more than twice the width of its page, and the
    /// Logs subtitle ran a full page-width past the right edge.
    /// </summary>
    private static void FitToParent(
        Control child, int rightMargin, int bottomMargin = -1)
    {
        var parent = child.Parent;
        if (parent is null) return;

        child.Anchor = AnchorStyles.Top | AnchorStyles.Left;

        void Apply()
        {
            var width = Math.Max(
                80, parent.ClientSize.Width - child.Left - rightMargin);
            var height = bottomMargin < 0
                ? child.Height
                : Math.Max(
                    60, parent.ClientSize.Height - child.Top - bottomMargin);
            child.SetBounds(child.Left, child.Top, width, height);
        }

        parent.Resize += (_, _) => Apply();
        parent.HandleCreated += (_, _) => Apply();
        Apply();
    }

}
