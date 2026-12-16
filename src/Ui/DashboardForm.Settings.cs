// SPDX-License-Identifier: MIT
using System.Drawing.Drawing2D;
using WhitehatSecurity.Core;

namespace WhitehatSecurity.Ui;

public sealed partial class DashboardForm
{
    private Panel BuildSettingsPage()
    {
        var page = new Panel { BackColor = Theme.Bg, Size = new Size(760, 550) };
        AddPageHeader(page, "Settings", PackageRuntime.AllowsAdministratorActions
            ? "Changes save automatically. Settings marked [admin] require administrator approval."
            : "Choose which alerts to receive and how to display them. Changes save automatically.");

        // Keep search and config actions in reach while scrolling through the settings.
        var search = new TextBox { Name = "SettingsSearch" };
        var searchBox = Theme.SearchBox(search, "Search settings");
        searchBox.Location = new Point(0, 76);
        searchBox.Width = page.Width - 412;
        searchBox.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
        page.Controls.Add(searchBox);

        void AddAction(string caption, int offset, int width, EventHandler handler)
        {
            var button = new Button
            {
                Text = caption, Location = new Point(page.Width - offset, 76),
                Size = new Size(width, 34), Anchor = AnchorStyles.Top | AnchorStyles.Right,
            };
            Theme.StyleButton(button);
            button.Click += handler;
            page.Controls.Add(button);
        }
        AddAction("Import config", 400, 116, OnImportSettingsClick);
        AddAction("Export config", 276, 116, OnExportSettingsClick);
        AddAction("Reset app defaults", 152, 152, OnResetSettingsClick);

        var viewport = new Panel
        {
            AutoScroll = true, Location = new Point(0, 128),
            Size = new Size(page.Width, page.Height - 128),
            Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
        };
        page.Controls.Add(viewport);
        var body = new Panel { Dock = DockStyle.Top, BackColor = Theme.Bg };
        viewport.Controls.Add(body);
        var sections = new List<SettingsSection>();
        SettingsSection Section(string title)
        {
            var section = new SettingsSection(body, title);
            sections.Add(section);
            return section;
        }

        var captionFont = Theme.Semibold(10f);
        var detailFont = Theme.Body(9f);
        void AddSwitch(SettingsSection section, string key, string label, string description,
            bool? initial = null)
        {
            var row = section.AddRow($"{label} {description} {key}", 66);
            var caption = new Label
            {
                Text = label, UseMnemonic = false, ForeColor = Theme.TextMain, Font = captionFont,
                Location = new Point(14, 11), Size = new Size(row.Width - 130, 21),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
            };
            var detail = new Label
            {
                Text = description, UseMnemonic = false, ForeColor = Theme.TextDim, Font = detailFont,
                Location = new Point(14, 33), Size = new Size(row.Width - 130, 32),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
            };
            var toggle = new SettingSwitch
            {
                AccessibleName = label, AccessibleDescription = description,
                Location = new Point(row.Width - 100, 15), Size = new Size(90, 36),
                Anchor = AnchorStyles.Top | AnchorStyles.Right, Font = detailFont,
                Tag = key, Checked = initial ?? _config.IsCategoryEnabled(key),
            };
            toggle.CheckedChanged += OnSettingsCheckChanged;
            _settingsCheckboxes.Add(key, toggle);
            row.Controls.AddRange(new Control[] { caption, detail, toggle });
        }

        var display = Section("Display & sound");
        AddSwitch(display, "EnableToastNotifications", "Enable toast notifications",
            "Show a Windows notification when an alert arrives.", _config.EnableToastNotifications);
        AddSwitch(display, "BeepOnAlert", "Beep on alert",
            "Play a system sound when an alert arrives.", _config.BeepOnAlert);

        var review = Section("Security log review");
        var reviewRow = review.AddRow("Review activity Windows failed logons remote desktop accounts 24 hours administrator UAC", 84);
        var reviewTitle = new Label
        {
            Text = "Sign-ins and new accounts · Last 24 hours", Font = captionFont,
            ForeColor = Theme.TextMain, Location = new Point(14, 11), Size = new Size(reviewRow.Width - 178, 22),
            Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
        };
        var reviewDetail = new Label
        {
            Text = "View counts on this PC. If Windows denies access, you can approve a one-time administrator read.",
            Font = detailFont, ForeColor = Theme.TextDim, Location = new Point(14, 34),
            Size = new Size(reviewRow.Width - 178, 46),
            Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
        };
        var reviewButton = new Button
        {
            Name = "ReviewSecurityLog", Text = "Review activity", AccessibleDescription = reviewDetail.Text,
            Location = new Point(reviewRow.Width - 152, 25), Size = new Size(136, 34),
            Anchor = AnchorStyles.Top | AnchorStyles.Right,
        };
        Theme.StyleButton(reviewButton, primary: true);
        reviewButton.Click += async (_, _) => await SecurityLogReview.ReviewAsync(this, reviewButton);
        reviewRow.Controls.AddRange(new Control[] { reviewTitle, reviewDetail, reviewButton });

        var categories = Section("Notification categories");
        AddSwitch(categories, "Firmware", "Firmware integrity changes",
            "New, modified or deleted driver and firmware files.");
        AddSwitch(categories, "Driver", "Driver changes", "Drivers loaded or removed from Windows.");
        AddSwitch(categories, "Service", "New services", "Newly installed or registered Windows services.");
        AddSwitch(categories, "Connection", "Unknown network connections",
            "Outbound connections from unrecognized processes. Off by default.");
        AddSwitch(categories, "Process", "Unsigned processes",
            "New processes running without a valid digital signature.");
        AddSwitch(categories, "Listener", "New listening ports", "Ports opened for incoming connections.");
        AddSwitch(categories, "Registry", "Registry startup key changes",
            "Changes to Run, RunOnce and tamper protection keys.");
        AddSwitch(categories, "Security", SecurityEventsLabel(), SecurityEventsDescription());
        AddSwitch(categories, "RDP", "Remote Desktop (RDP) status", "Notify when Remote Desktop is enabled.");
        AddSwitch(categories, "Hosts", "Hosts file modifications", "Changes to the hosts file that could redirect DNS.");

        var detection = Section("Behavioural detection");
        AddSwitch(detection, "HiddenProcess", "Hidden processes",
            "Processes visible to the kernel but missing from the normal process list.");
        AddSwitch(detection, "Memory", "Executable private memory",
            "Private memory with read, write and execute permissions.");
        AddSwitch(detection, "BYOVD", "Vulnerable drivers",
            "Loaded drivers with names matching known vulnerable drivers.");

        if (PackageRuntime.AllowsAdministratorActions)
        {
            var profiles = Section("Firewall profiles  [admin]");
            AddSwitch(profiles, "FW_DomainProfile", "Domain firewall profile",
                "Enable Windows Firewall for domain networks.", _config.FW_DomainProfile);
            AddSwitch(profiles, "FW_PrivateProfile", "Private firewall profile",
                "Enable Windows Firewall for private networks.", _config.FW_PrivateProfile);
            AddSwitch(profiles, "FW_PublicProfile", "Public firewall profile",
                "Enable Windows Firewall for public networks.", _config.FW_PublicProfile);

            var rules = Section("Firewall block rules  [admin]");
            AddSwitch(rules, "FW_BlockInbound", "Block all inbound traffic",
                "Block all incoming traffic until you remove this rule.", _config.FW_BlockInbound);
            AddSwitch(rules, "FW_BlockPing", "Block ICMP ping",
                "Block incoming ping requests.", _config.FW_BlockPing);
            AddSwitch(rules, "FW_BlockLAN", "Block LAN traffic",
                "Isolate this PC from your local network.", _config.FW_BlockLAN);
            AddSwitch(rules, "FW_BlockDevices", "Block device discovery",
                "Block SMB, NetBIOS, LLMNR and mDNS.", _config.FW_BlockDevices);

            var hosts = Section("Host-based protection  [admin]");
            AddSwitch(hosts, "PF_BlockTrackers", "Block trackers",
                "Block known tracking domains through the hosts file.", _config.PF_BlockTrackers);
            AddSwitch(hosts, "PF_BlockMalware", "Block malware",
                "Block known malware domains through the hosts file.", _config.PF_BlockMalware);
            AddSwitch(hosts, "PF_BlockTelemetry", "Block telemetry",
                "Block Windows and third-party telemetry domains.", _config.PF_BlockTelemetry);

            var dns = Section("DNS & secure DNS  [admin]");
            AddDnsProviderRow(dns);
#if !STORE_BUILD
            AddSwitch(dns, "DNS_DoH", "Enable DNS over HTTPS",
                "Encrypt DNS queries. Choose a compatible provider to enable this option.", _config.DNS_DoH);
#endif
            ApplyDnsControlState();
        }

        var empty = new Label
        {
            Text = "No matching settings. Try another search.", AutoSize = true,
            Font = Theme.Body(), ForeColor = Theme.TextDim, Location = new Point(0, 8),
        };
        body.Controls.Add(empty);
        void Filter()
        {
            // Reposition the existing controls. Rebuilding would lose state while an
            // administrator prompt is open and could fire CheckedChanged again.
            viewport.AutoScrollPosition = Point.Empty;
            body.SuspendLayout();
            var query = search.Text.Trim();
            var y = 0;
            foreach (var section in sections)
                y = section.Arrange(y, query);
            empty.Visible = y == 0;
            body.Height = Math.Max(48, y);
            body.ResumeLayout();
        }
        search.TextChanged += (_, _) => Filter();
        search.KeyDown += (_, e) =>
        {
            if (e.KeyCode != Keys.Escape || search.TextLength == 0) return;
            search.Clear();
            e.SuppressKeyPress = true;
        };
        Filter();
        return page;
    }

    private void AddDnsProviderRow(SettingsSection section)
    {
        var row = section.AddRow("DNS provider Apply / Repair " +
            string.Join(" ", DnsConfiguration.ProviderNames), 90);
        var caption = new Label
        {
            Text = "DNS provider", AutoSize = true, Font = Theme.Semibold(10),
            ForeColor = Theme.TextMain, Location = new Point(14, 18),
        };
        _dnsProviderCombo = new ComboBox
        {
            AccessibleName = "DNS provider", DropDownStyle = ComboBoxStyle.DropDownList,
            BackColor = Theme.BtnHover, ForeColor = Theme.TextMain,
            FlatStyle = FlatStyle.Flat, Font = Theme.Body(),
            Location = new Point(row.Width - 358, 15), Width = 202,
            Anchor = AnchorStyles.Top | AnchorStyles.Right,
        };
        _dnsProviderCombo.Items.AddRange(DnsConfiguration.ProviderNames.ToArray<object>());
        _dnsProviderCombo.SelectedItem = _config.DNS_Provider;
        _dnsProviderCombo.SelectedIndexChanged += OnDnsProviderChanged;
        _dnsApplyButton = new Button
        {
            Text = "Apply / Repair", Location = new Point(row.Width - 144, 10),
            Size = new Size(128, 34), Anchor = AnchorStyles.Top | AnchorStyles.Right,
        };
        Theme.StyleButton(_dnsApplyButton, primary: true);
        _dnsApplyButton.Click += OnApplyDnsClick;
        _dnsStatusLabel = new Label
        {
            Text = "Ready to apply and verify", Font = Theme.Body(9), ForeColor = Theme.TextDim,
            Location = new Point(14, 48), Size = new Size(row.Width - 30, 38),
            Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
        };
        row.Controls.AddRange(new Control[] { caption, _dnsProviderCombo, _dnsApplyButton, _dnsStatusLabel });
    }

    private sealed class SettingsSection
    {
        private readonly Label _heading;
        private readonly SurfacePanel _card;
        private readonly List<(Panel Row, string Terms)> _rows = new();

        public SettingsSection(Panel body, string title)
        {
            _heading = new Label
            {
                Text = title, Font = Theme.SectionTitle(), ForeColor = Theme.TextMain,
                AutoSize = true, UseMnemonic = false,
            };
            _card = new SurfacePanel
            {
                Width = body.Width - 8, Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
            };
            body.Controls.AddRange(new Control[] { _heading, _card });
        }

        public Panel AddRow(string terms, int height)
        {
            var row = new Panel
            {
                BackColor = Theme.Card, Left = 4, Width = _card.Width - 8, Height = height,
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
            };
            row.Paint += (_, e) =>
            {
                if (row.Top <= 4) return;
                using var pen = new Pen(Theme.Border);
                e.Graphics.DrawLine(pen, 14, 0, row.Width - 14, 0);
            };
            _card.Controls.Add(row);
            _rows.Add((row, terms));
            return row;
        }

        public int Arrange(int top, string query)
        {
            bool Matches(string text) => text.Contains(query, StringComparison.OrdinalIgnoreCase);
            var showAll = Matches(_heading.Text);
            var y = 4;
            foreach (var (row, terms) in _rows)
            {
                var show = showAll || Matches(terms);
                row.Visible = show;
                if (!show) continue;
                row.Top = y;
                row.Invalidate();
                y += row.Height;
            }
            _heading.Visible = _card.Visible = y > 4;
            if (y == 4) return top;
            _heading.Top = top;
            _card.Top = top + 32;
            _card.Height = y + 4;
            return _card.Bottom + 20;
        }
    }

    // A real CheckBox retains the native accessibility state, tab order and
    // Space key handling. Only the switch is clickable, not the entire row.
    private sealed class SettingSwitch : CheckBox
    {
        public SettingSwitch()
        {
            Cursor = Cursors.Hand;
            FlatStyle = FlatStyle.Flat;
            DoubleBuffered = true;
            AutoSize = false;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.Clear(Theme.Card);
            var hover = Enabled && ClientRectangle.Contains(PointToClient(System.Windows.Forms.Cursor.Position));
            var text = Enabled ? Theme.BodyText : Theme.TextDim;
            TextRenderer.DrawText(g, Checked ? "On" : "Off", Font,
                new Rectangle(0, 0, 34, Height), text, TextFormatFlags.Right | TextFormatFlags.VerticalCenter);
            g.SmoothingMode = SmoothingMode.AntiAlias;
            var track = !Enabled ? Theme.Border : Checked ? Theme.Accent : Theme.TextDim;
            using var rail = new SolidBrush(track);
            using var thumb = new SolidBrush(Checked ? Theme.OnAccent : Theme.Bg);
            using var path = Theme.Rounded(new Rectangle(43, 7, 40, 22), 11);
            g.FillPath(rail, path);
            var r = hover ? 8 : 7;
            g.FillEllipse(thumb, (Checked ? 72 : 54) - r, 18 - r, r * 2, r * 2);
            if (Focused && ShowFocusCues)
                ControlPaint.DrawFocusRectangle(g, Rectangle.Inflate(ClientRectangle, -1, -1),
                    Theme.TextMain, Theme.Card);
        }
    }
}
