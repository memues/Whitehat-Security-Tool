// SPDX-License-Identifier: MIT
using System.Drawing.Drawing2D;

namespace WhitehatSecurity.Ui;

/// <summary>Retain native column, selection and keyboard behaviour in all dashboard tables.</summary>
internal sealed class DashboardList : ListView
{
    private readonly Font _header = Theme.Semibold(9);
    private readonly Font _badge = Theme.Semibold(8.5f);
    private readonly ImageList _rows = new() { ImageSize = new Size(1, 33) };
    private string _emptyMessage = "No alerts yet";
    public string EmptyMessage
    {
        get => _emptyMessage;
        set { _emptyMessage = value; Invalidate(); }
    }
    public int SeverityColumn { get; set; } = 1;

    public DashboardList()
    {
        View = View.Details;
        FullRowSelect = true;
        MultiSelect = false;
        HideSelection = false;
        OwnerDraw = true;
        BorderStyle = BorderStyle.None;
        DoubleBuffered = true;
        SmallImageList = _rows;
        Font = Theme.Body();
        BackColor = Theme.Card;
        ForeColor = Theme.BodyText;
        HeaderStyle = ColumnHeaderStyle.Nonclickable;
        ShowItemToolTips = true;
        DrawColumnHeader += DrawHeader;
        DrawSubItem += DrawCell;
    }

    private const TextFormatFlags CellFlags = TextFormatFlags.SingleLine
        | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis
        | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding;

    private void DrawHeader(object? sender, DrawListViewColumnHeaderEventArgs e)
    {
        using var fill = new SolidBrush(Theme.ListHeaderBg);
        e.Graphics.FillRectangle(fill, e.Bounds);
        var rect = Rectangle.Inflate(e.Bounds, -10, 0);
        TextRenderer.DrawText(e.Graphics, e.Header?.Text, _header, rect, Theme.ListHeaderFg, CellFlags);
    }

    private void DrawCell(object? sender, DrawListViewSubItemEventArgs e)
    {
        if (e.Item is null || e.SubItem is null || e.Bounds.Width < 1) return;
        var g = e.Graphics;
        var bounds = e.Bounds;
        var background = e.Item.Selected ? Theme.ListSelBg : BackColor;
        using var fill = new SolidBrush(background);
        using var line = new Pen(Theme.Border);
        g.FillRectangle(fill, bounds);
        g.DrawLine(line, bounds.Left, bounds.Bottom - 1, bounds.Right, bounds.Bottom - 1);
        var rect = Rectangle.Inflate(bounds, -10, 0);
        if (rect.Width <= 0) return;
        var text = e.SubItem.Text;
        if (e.ColumnIndex == SeverityColumn)
        {
            var color = e.Item.ForeColor;
            var badge = new Rectangle(rect.Left, bounds.Top + (bounds.Height - 21) / 2, Math.Min(54, rect.Width), 21);
            using var path = Theme.Rounded(badge, 5);
            using var tint = new SolidBrush(Color.FromArgb(32, color));
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.FillPath(tint, path);
            TextRenderer.DrawText(g, text, _badge, badge, color, CellFlags | TextFormatFlags.HorizontalCenter);
        }
        else
        {
            var color = e.Item.Selected || e.ColumnIndex == 3 ? Theme.TextMain : ForeColor;
            TextRenderer.DrawText(g, text, Font, rect, color, CellFlags);
        }
    }

    // Native list views paint their own background. Draw the empty state after
    // that pass, outside the header, without placing a control over the rows.
    protected override void WndProc(ref Message m)
    {
        base.WndProc(ref m);
        const int WmPaint = 0x000F, WmPrintClient = 0x0318;
        if (m.Msg is not (WmPaint or WmPrintClient) || !IsHandleCreated
            || Items.Count != 0 || ClientSize.Height < 54 || string.IsNullOrEmpty(_emptyMessage)) return;
        using var g = m.Msg == WmPrintClient && m.WParam != IntPtr.Zero
            ? Graphics.FromHdc(m.WParam) : CreateGraphics();
        var rect = new Rectangle(10, 25, ClientSize.Width - 20, ClientSize.Height - 25);
        TextRenderer.DrawText(g, _emptyMessage, Font, rect, Theme.TextDim, CellFlags | TextFormatFlags.HorizontalCenter);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            SmallImageList = null;
            _rows.Dispose();
            _header.Dispose();
            _badge.Dispose();
        }
        base.Dispose(disposing);
    }
}
