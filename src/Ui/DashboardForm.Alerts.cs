// SPDX-License-Identifier: MIT
using WhitehatSecurity.Core;

namespace WhitehatSecurity.Ui;

public sealed partial class DashboardForm
{
    // Native dropdown keyboard handling and accessibility, with a taller
    // hit target and matching surface when the list is collapsed.
    private sealed class FilterBox : ComboBox
    {
        private readonly Font _arrow = Theme.Symbol(9);
        public FilterBox()
        {
            DrawMode = DrawMode.OwnerDrawFixed;
            ItemHeight = 28;
            SetStyle(ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer, true);
        }

        protected override void OnDrawItem(DrawItemEventArgs e)
        {
            if (e.Index < 0) return;
            e.DrawBackground();
            TextRenderer.DrawText(e.Graphics, GetItemText(Items[e.Index]), Font,
                Rectangle.Inflate(e.Bounds, -5, 0), e.ForeColor,
                TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix);
            e.DrawFocusRectangle();
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            e.Graphics.Clear(BackColor);
            const TextFormatFlags flags = TextFormatFlags.SingleLine | TextFormatFlags.VerticalCenter;
            TextRenderer.DrawText(e.Graphics, Text, Font, new Rectangle(6, 0, Width - 29, Height),
                ForeColor, flags | TextFormatFlags.EndEllipsis);
            TextRenderer.DrawText(e.Graphics, "\uE70D", _arrow, new Rectangle(Width - 23, 0, 22, Height),
                Theme.BodyText, flags | TextFormatFlags.HorizontalCenter);
            if (Focused) ControlPaint.DrawBorder(e.Graphics, ClientRectangle, Theme.Accent, ButtonBorderStyle.Solid);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) _arrow.Dispose();
            base.Dispose(disposing);
        }
    }

    private Panel BuildAlertsPage()
    {
        var page = new Panel { BackColor = Theme.Bg };
        AddPageHeader(page, "Alert history", "Select an alert for details or export the filtered results.");
        var search = Theme.SearchBox(_alertSearch, "Search alerts");
        search.Top = 76;
        _alertSearch.TextChanged += OnAlertSearchChanged;
        page.Controls.Add(search);

        void AddFilter(ComboBox filter, string name, int width, string[] values)
        {
            filter.AccessibleName = name;
            filter.DropDownStyle = ComboBoxStyle.DropDownList;
            filter.BackColor = Theme.BtnHover;
            filter.ForeColor = Theme.TextMain;
            filter.FlatStyle = FlatStyle.Flat;
            filter.Font = Theme.Body();
            filter.Width = width;
            filter.Items.AddRange(values);
            filter.SelectedIndex = 0;
            filter.SelectedIndexChanged += OnAlertFilterChanged;
            page.Controls.Add(filter);
        }
        AddFilter(_alertSeverityFilter, "Severity", 107, ["All levels", "Crit", "High", "Med", "Low", "Info"]);
        AddFilter(_alertCategoryFilter, "Category", 138,
            ["All categories", "Connection", "Listener", "Process", "Driver", "Service",
             "Registry", "Hosts", "Firmware", "HiddenProcess", "Memory", "BYOVD", "RDP", "Security"]);
        void AddCommand(Button button, string caption, int width, EventHandler action)
        {
            button.Text = caption;
            button.Size = new Size(width, 34);
            Theme.StyleButton(button);
            button.Click += action;
            page.Controls.Add(button);
        }
        AddCommand(_btnExportCsv, "Export CSV", 95, OnExportCsvClick);
        AddCommand(_btnExportJson, "Export JSON", 104, OnExportJsonClick);
        AddCommand(_btnClearAlerts, "Clear all", 80, OnClearAlertsClick);
        _btnClearAlerts.ForeColor = Theme.Red;

        // Right-click context menu on the alerts list. Items hidden/shown
        // dynamically based on which fields the selected alert populates.
        _alertContextMenu = new ContextMenuStrip();
        _ctxCopyRow.Click     += OnAlertCopyRowClick;
        _ctxCopyMessage.Click += OnAlertCopyMessageClick;
        _ctxIpLookup.Click    += OnIpLookupClick;
        _ctxBlockIp.Click     += OnBlockIpClick;
        _ctxKill.Click        += OnKillProcessClick;
        _ctxOpenLog.Click     += OnOpenLogClick;
        _ctxRegedit.Click     += OnRegeditClick;
        _ctxInspect.Click     += OnInspectThreatClick;
        _ctxRemediate.Click   += OnRemediateClick;
        _alertContextMenu.Items.AddRange(new ToolStripItem[]
        {
            _ctxCopyRow, _ctxCopyMessage,
            new ToolStripSeparator(),
            _ctxInspect, _ctxOpenLog, _ctxRegedit, _ctxRemediate,
            new ToolStripSeparator(),
            _ctxIpLookup, _ctxBlockIp, _ctxKill,
        });
        _alertContextMenu.Opening += OnAlertContextMenuOpening;

        _alertsList.AccessibleName = "Alert history";
        _alertsList.HeaderStyle = ColumnHeaderStyle.Clickable;
        _alertsList.Columns.Add("Time", 83);
        _alertsList.Columns.Add("Severity", 80);
        _alertsList.Columns.Add("Category", 113);
        _alertsList.Columns.Add("Title", 155);
        _alertsList.Columns.Add("Message", 190);
        _alertsList.SelectedIndexChanged += OnAlertSelected;
        _alertsList.ColumnClick += OnAlertColumnClick;
        _alertsList.ContextMenuStrip = _alertContextMenu;
        page.Controls.Add(_alertsList);

        _alertDetail.Padding = new Padding(16, 14, 16, 12);
        _alertDetailTitle.Font = Theme.Semibold(11);
        _alertDetailTitle.UseMnemonic = false;
        _alertDetailTitle.ForeColor = Theme.TextDim;
        _alertDetailTitle.Dock = DockStyle.Top;
        _alertDetailTitle.Height = 32;
        _alertDetailTitle.AutoEllipsis = true;
        _alertDetailBody.AccessibleName = "Alert details";
        _alertDetailBody.Dock = DockStyle.Fill;
        _alertDetailBody.Multiline = true;
        _alertDetailBody.ReadOnly = true;
        _alertDetailBody.WordWrap = true;
        _alertDetailBody.ScrollBars = ScrollBars.Vertical;
        _alertDetailBody.BackColor = Theme.Card;
        _alertDetailBody.ForeColor = Theme.BodyText;
        _alertDetailBody.Font = Theme.Mono(10);
        _alertDetailBody.BorderStyle = BorderStyle.None;

        // Action buttons. Every entry in the right-click menu has a button
        // here as well, so the actions are discoverable without knowing the
        // context menu exists. The flow panel wraps and auto-sizes, which is
        // what keeps them inside the panel at every window size.
        _alertActions.Dock          = DockStyle.Bottom;
        _alertActions.AutoSize      = true;
        _alertActions.AutoSizeMode  = AutoSizeMode.GrowAndShrink;
        _alertActions.WrapContents  = true;
        _alertActions.FlowDirection = FlowDirection.LeftToRight;
        _alertActions.Padding       = new Padding(0, 8, 0, 0);
        _alertActions.Margin        = Padding.Empty;
        _alertActions.BackColor     = Theme.Card;

        StyleActionButton(_btnInspectThreat, "Inspect Finding");
        _btnInspectThreat.Click += OnInspectThreatClick;
        StyleActionButton(_btnOpenLog, "Show File in Explorer");
        _btnOpenLog.Click += OnOpenLogClick;
        StyleActionButton(_btnRegedit, "Open in Regedit");
        _btnRegedit.Click += OnRegeditClick;
        StyleActionButton(_btnRemediate, "Remediate");
        _btnRemediate.Click += OnRemediateClick;
        StyleActionButton(_btnUndoRemediation, "Undo");
        _btnUndoRemediation.Click += OnUndoRemediationClick;
        StyleActionButton(_btnIpLookup, "IP Lookup");
        _btnIpLookup.Click += OnIpLookupClick;
        StyleActionButton(_btnBlockIp, "Block IP");
        _btnBlockIp.Click += OnBlockIpClick;
        StyleActionButton(_btnKillProcess, "Kill Process");
        _btnKillProcess.Click += OnKillProcessClick;
        _btnKillProcess.ForeColor = Theme.Red;
        StyleActionButton(_btnCopyRow, "Copy Row");
        _btnCopyRow.Click += OnAlertCopyRowClick;
        StyleActionButton(_btnCopyMessage, "Copy Message");
        _btnCopyMessage.Click += OnAlertCopyMessageClick;
        _alertActions.Controls.AddRange(new Control[]
        {
            _btnInspectThreat, _btnOpenLog, _btnRegedit,
            _btnRemediate, _btnUndoRemediation,
            _btnIpLookup, _btnBlockIp, _btnKillProcess,
            _btnCopyRow, _btnCopyMessage,
        });

        // Fill first, then the docked edges: WinForms docks from the end of
        // the collection inwards, so this order gives the body the space the
        // title and the button strip do not take.
        _alertDetail.Controls.Add(_alertDetailBody);
        _alertDetail.Controls.Add(_alertDetailTitle);
        _alertDetail.Controls.Add(_alertActions);

        page.Controls.Add(_alertDetail);

        // Hide all action buttons until an alert is selected
        ClearAlertDetail();

        void LayoutAlertsPage()
        {
            int w = page.ClientSize.Width, h = page.ClientSize.Height;
            if (w < 540) return;
            const int gap = 8;
            _btnClearAlerts.Location = new Point(w - _btnClearAlerts.Width, 76);
            _btnExportJson.Location = new Point(_btnClearAlerts.Left - _btnExportJson.Width - gap, 76);
            _btnExportCsv.Location = new Point(_btnExportJson.Left - _btnExportCsv.Width - gap, 76);
            _alertCategoryFilter.Location = new Point(_btnExportCsv.Left - _alertCategoryFilter.Width - 14, 76);
            _alertSeverityFilter.Location = new Point(_alertCategoryFilter.Left - _alertSeverityFilter.Width - gap, 76);
            search.Width = Math.Max(90, _alertSeverityFilter.Left - gap);
            _alertSearch.PlaceholderText = search.Width < 140 ? "Search" : "Search alerts";
            int detailWidth = Math.Clamp(w * 36 / 100, 276, 480);
            int listWidth = w - detailWidth - 14;
            _alertsList.SetBounds(0, 126, listWidth, Math.Max(100, h - 126));
            _alertDetail.SetBounds(w - detailWidth, 126, detailWidth, _alertsList.Height);
            // The full message is available in the detail pane at every size.
            // Use the additional column only when both it and the title fit.
            int space = _alertsList.ClientSize.Width - 276;
            _alertsList.Columns[4].Width = space >= 344 ? space / 2 : 0;
            _alertsList.Columns[3].Width = Math.Max(108, space - _alertsList.Columns[4].Width);
        }
        page.Resize += (_, _) => LayoutAlertsPage();
        page.HandleCreated += (_, _) => LayoutAlertsPage();
        _alertsList.ClientSizeChanged += (_, _) => LayoutAlertsPage();
        return page;
    }

    private static void StyleActionButton(Button btn, string text)
    {
        btn.Text = text;
        btn.AutoSize = true;
        btn.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        btn.MinimumSize = new Size(0, 30);
        btn.Padding = new Padding(6, 2, 6, 2);
        btn.Margin = new Padding(0, 0, 7, 7);
        Theme.StyleButton(btn);
        btn.Visible = false;
    }
}
