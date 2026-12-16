// SPDX-License-Identifier: MIT
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;

namespace WhitehatSecurity.Ui;

internal static class Theme
{
    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

    internal static void ApplyDarkCaption(Form form)
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 19041)) return;
        const int UseImmersiveDarkMode = 20;
        int dark = 1;
        DwmSetWindowAttribute(form.Handle, UseImmersiveDarkMode, ref dark, sizeof(int));
    }

    public static readonly Color Bg         = Color.FromArgb(13, 19, 29);
    public static readonly Color Sidebar    = Color.FromArgb(17, 25, 37);
    public static readonly Color Card       = Color.FromArgb(23, 33, 48);
    public static readonly Color Border     = Color.FromArgb(40, 54, 72);
    public static readonly Color CardHover  = Color.FromArgb(31, 45, 63);
    public static readonly Color BtnHover   = Color.FromArgb(38, 53, 73);
    public static readonly Color TextMain   = Color.FromArgb(241, 246, 252);
    public static readonly Color BodyText   = Color.FromArgb(202, 213, 228);
    public static readonly Color TextDim    = Color.FromArgb(156, 173, 195);
    public static readonly Color Accent     = Color.FromArgb(91, 225, 195);
    public static readonly Color OnAccent   = Color.FromArgb(7, 37, 36);
    public static readonly Color AccentDim  = Color.FromArgb(24, 59, 61);
    public static readonly Color AccentBlue = Color.FromArgb(130, 184, 255);
    public static readonly Color Purple     = Color.FromArgb(184, 163, 255);
    public static readonly Color Green      = Accent;
    public static readonly Color Red        = Color.FromArgb(255, 129, 139);
    public static readonly Color Orange     = Color.FromArgb(255, 185, 109);
    public static readonly Color Yellow     = Color.FromArgb(248, 211, 130);
    public static readonly Color SevCrit    = Red;
    public static readonly Color SevHigh    = Orange;
    public static readonly Color SevMed     = AccentBlue;
    public static readonly Color SevInfo    = TextDim;
    public static readonly Color ListHeaderBg = Color.FromArgb(29, 42, 60);
    public static readonly Color ListHeaderFg = BodyText;
    public static readonly Color ListSelBg    = Color.FromArgb(32, 65, 78);
    public static readonly Color Separator    = Border;
    public static readonly Color ConsoleBg    = Color.FromArgb(10, 15, 23);
    public static readonly Color ConsoleText  = BodyText;
    public static readonly Color PostureGood  = Green;
    public static readonly Color PostureBad   = Orange;
    public static readonly Color PostureNa    = TextDim;

    public static Font Body(float size = 9.5f, FontStyle style = FontStyle.Regular)
        => new("Segoe UI", size, style);
    public static Font Semibold(float size = 9.5f) => new("Segoe UI Semibold", size);
    public static Font Mono(float size = 9f, FontStyle style = FontStyle.Regular)
        => new("Consolas", size, style);
    public static Font PageTitle() => Semibold(20);
    public static Font SectionTitle() => Semibold(12);
    public static Font CardLabel() => Semibold(9.5f);
    public static Font CardValue() => Semibold(22);
    public static Font NavBtn() => Semibold(10.5f);

    // Use the Windows glyph set, including the matching Windows 10 fallback.
    public static Font Symbol(float size) =>
        new(OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22000)
            ? "Segoe Fluent Icons" : "Segoe MDL2 Assets", size);

    public static Label Icon(string glyph, Color color, float size = 14f) => new()
    {
        Text = glyph, Font = Symbol(size), AutoSize = true, ForeColor = color,
        AccessibleRole = AccessibleRole.None, UseMnemonic = false,
    };

    public static void StyleButton(Button button, bool primary = false)
    {
        button.FlatStyle = FlatStyle.Flat;
        button.FlatAppearance.BorderSize = 0;
        button.FlatAppearance.MouseOverBackColor = primary ? Color.FromArgb(128, 238, 213) : Color.FromArgb(50, 69, 92);
        button.FlatAppearance.MouseDownBackColor = primary ? Color.FromArgb(67, 200, 179) : ListSelBg;
        button.BackColor = primary ? Accent : BtnHover;
        button.ForeColor = primary ? OnAccent : TextMain;
        button.Font = Semibold(9.5f);
        button.Cursor = Cursors.Hand;
    }

    public static SurfacePanel SearchBox(TextBox input, string placeholder)
    {
        var panel = new SurfacePanel { Size = new Size(220, 34), Radius = 7 };
        var icon = Icon("\uE721", TextDim, 11);
        icon.Location = new Point(8, 9);
        input.AccessibleName = placeholder;
        input.PlaceholderText = placeholder;
        input.BackColor = Card;
        input.ForeColor = TextMain;
        input.Font = Body();
        input.BorderStyle = BorderStyle.None;
        input.SetBounds(34, 8, panel.Width - 44, 18);
        input.Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Top;
        input.GotFocus += (_, _) => panel.Outline = Accent;
        input.LostFocus += (_, _) => panel.Outline = Border;
        icon.Click += (_, _) => input.Focus();
        panel.Click += (_, _) => input.Focus();
        panel.Controls.AddRange([icon, input]);
        return panel;
    }

    public static Color SeverityColor(Core.AlertSeverity sev) => sev switch
    {
        Core.AlertSeverity.Crit => SevCrit,
        Core.AlertSeverity.High => SevHigh,
        Core.AlertSeverity.Med  => SevMed,
        Core.AlertSeverity.Low  => Purple,
        _                       => SevInfo,
    };

    public static GraphicsPath Rounded(Rectangle rect, int radius)
    {
        var path = new GraphicsPath();
        int d = Math.Min(radius * 2, Math.Min(rect.Width, rect.Height));
        if (d <= 1) { path.AddRectangle(rect); return path; }
        path.AddArc(rect.Left, rect.Top, d, d, 180, 90);
        path.AddArc(rect.Right - d, rect.Top, d, d, 270, 90);
        path.AddArc(rect.Right - d, rect.Bottom - d, d, d, 0, 90);
        path.AddArc(rect.Left, rect.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }
}

internal sealed class SurfacePanel : Panel
{
    private Color _outline = Theme.Border;
    public Color Outline
    {
        get => _outline;
        set { _outline = value; Invalidate(); }
    }
    public int Radius { get; set; } = 10;

    public SurfacePanel()
    {
        BackColor = Theme.Card;
        DoubleBuffered = true;
        ResizeRedraw = true;
    }

    protected override void OnPaintBackground(PaintEventArgs e)
    {
        e.Graphics.Clear(Parent?.BackColor ?? Theme.Bg);
        if (Width < 2 || Height < 2) return;
        using var shape = Theme.Rounded(new Rectangle(0, 0, Width - 1, Height - 1), Radius);
        using var fill = new SolidBrush(BackColor);
        using var line = new Pen(Outline);
        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
        e.Graphics.FillPath(fill, shape);
        e.Graphics.DrawPath(line, shape);
    }
}
