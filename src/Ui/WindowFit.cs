// SPDX-License-Identifier: MIT
// Keeps top-level windows inside the working area of the screen they open on.
//
// The process runs DPI-unaware with GDI scaling (ApplicationHighDpiMode in
// WhitehatSecurity.csproj), so every size in the hand-written layouts is in
// 96-DPI logical pixels and Windows multiplies the whole window by the display
// scale. A 1080x720 dashboard therefore needs a 1080x720 *logical* working
// area. 2560x1600 at 200 % leaves 1280x752, but 1920x1080 at 150 % leaves
// only about 1280x672 and 1366x768 at 125 % about 1093x566. Without this clamp
// the bottom of the window, and at the minimum size part of the content, would
// sit under the taskbar or off-screen (Microsoft Store policy 10.1.2.10).

using System;
using System.Drawing;
using System.Windows.Forms;

namespace WhitehatSecurity.Ui;

public static class WindowFit
{
    /// <summary>
    /// Shrinks <paramref name="form"/>'s size and minimum size to the working
    /// area of the screen it opens on, and centres it there, just before it is
    /// first shown.
    /// </summary>
    public static void KeepOnScreen(Form form)
    {
        ArgumentNullException.ThrowIfNull(form);
        form.Load += (_, _) => Apply(form, Screen.FromPoint(Control.MousePosition).WorkingArea);
    }

    /// <summary>The largest size not exceeding either argument.</summary>
    public static Size Fit(Size requested, Rectangle workingArea) => new(
        Math.Max(0, Math.Min(requested.Width, workingArea.Width)),
        Math.Max(0, Math.Min(requested.Height, workingArea.Height)));

    /// <summary>Top-left corner that centres a window of <paramref name="size"/>.</summary>
    public static Point Centre(Size size, Rectangle workingArea) => new(
        workingArea.Left + Math.Max(0, (workingArea.Width - size.Width) / 2),
        workingArea.Top + Math.Max(0, (workingArea.Height - size.Height) / 2));

    internal static void Apply(Form form, Rectangle workingArea)
    {
        if (workingArea.Width <= 0 || workingArea.Height <= 0) return;
        // Minimum first: a minimum larger than the new size would win.
        if (form.MinimumSize != Size.Empty)
            form.MinimumSize = Fit(form.MinimumSize, workingArea);
        form.Size = Fit(form.Size, workingArea);
        if (form.StartPosition is FormStartPosition.CenterScreen
            or FormStartPosition.WindowsDefaultLocation)
        {
            form.StartPosition = FormStartPosition.Manual;
            form.Location = Centre(form.Size, workingArea);
        }
    }
}
