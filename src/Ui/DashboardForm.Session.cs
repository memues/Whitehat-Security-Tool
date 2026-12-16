// SPDX-License-Identifier: MIT
using WhitehatSecurity.Core;

namespace WhitehatSecurity.Ui;

public sealed partial class DashboardForm
{
    internal event Action? ExitRequested;

    private void ShowSession()
    {
        using var session = new Form
        {
            Text = "Whitehat Security Tool  ·  Current session",
            Name = "SessionDetails", StartPosition = FormStartPosition.CenterParent,
            ClientSize = new Size(468, 276), FormBorderStyle = FormBorderStyle.FixedDialog,
            MinimizeBox = false, MaximizeBox = false, ShowInTaskbar = false, ShowIcon = false,
            BackColor = Theme.Bg, ForeColor = Theme.TextMain, Font = Theme.Body(),
        };
        session.HandleCreated += (_, _) => Theme.ApplyDarkCaption(session);
        WindowFit.KeepOnScreen(session);
        AddText(session, "App uptime", Theme.SectionTitle(), Theme.BodyText, 20, 16);
        var elapsed = AddText(session, "", Theme.CardValue(), Theme.TextMain, 18, 45);
        AddText(session, $"Started    {Program.StartedAt:dd MMM yyyy  HH:mm:ss}", Theme.Body(10), Theme.BodyText, 20, 98);
        var status = AddText(session, "", Theme.Semibold(10), Theme.Accent, 20, 130);
        AddText(session, "Exiting Whitehat stops monitoring and closes the tray icon.", Theme.Body(), Theme.TextDim, 20, 170);
        Button ActionButton(string label, int x, int width, DialogResult result)
        {
            var button = new Button { Text = label, Bounds = new Rectangle(x, 220, width, 35), DialogResult = result };
            Theme.StyleButton(button);
            session.Controls.Add(button);
            return button;
        }
        var console = ActionButton("Open console", 22, 130, DialogResult.OK);
        var exit = ActionButton("Exit Whitehat", 204, 130, DialogResult.Abort);
        exit.ForeColor = Theme.Red;
        exit.Enabled = ExitRequested is not null;
        session.CancelButton = ActionButton("Close", 344, 102, DialogResult.Cancel);
        session.AcceptButton = console;
        void Tick()
        {
            var up = DateTime.Now - Program.StartedAt;
            elapsed.Text = $"{(int)up.TotalHours:D2}:{up.Minutes:D2}:{up.Seconds:D2}";
            status.ForeColor = _host.IsRunning ? Theme.Green : Theme.Orange;
            status.Text = (_host.IsRunning ? "Monitoring active" : "Monitoring stopped") +
                $"    ·    {_host.Engines.Count} engines    ·    {_sink.Count} alerts";
        }
        using var timer = new System.Windows.Forms.Timer { Interval = 1000 };
        timer.Tick += (_, _) => Tick();
        Tick();
        timer.Start();
        var choice = session.ShowDialog(this);
        timer.Stop();
        if (choice == DialogResult.OK) ShowPage("Console");
        if (choice == DialogResult.Abort && ActivityActions.Confirm(this,
            "Exit Whitehat Security Tool and stop monitoring? Open the app again to resume.", "Exit Whitehat"))
            ExitRequested?.Invoke();
    }
}
