// SPDX-License-Identifier: MIT
using System.Diagnostics;
using System.Net;
using System.Runtime.CompilerServices;
using System.Windows.Forms;
using WhitehatSecurity.Core;
using WhitehatSecurity.Native;
using WhitehatSecurity.Ui;

// Synthetic snapshots only. No process handles, live TCP lookups or action clicks.
internal static class ActivityTests
{
    private static readonly DesktopProcess App = new(
        4820, "Sample", 638123456789012345L, @"C:\Example\Sample.exe", 4194304, null);
    private static readonly ConnectionReview Tcp = new(App, new(IPAddress.Parse("192.0.2.4"), 53421),
        new(IPAddress.Parse("198.51.100.8"), 443), nameof(MibTcpState.Established));

    public static void Run(Action<string, Action> run)
    {
        run("TCP command accepts only a canonical process identity and endpoint pair", () =>
        {
            var args = Tcp.ToArguments();
            var parsed = ConnectionReview.ParseArguments(args);
            Check(parsed is { } p && p.Pid == App.Pid && p.StartedUtcTicks == App.StartedUtcTicks
                && p.Local.Equals(Tcp.Local) && p.Remote.Equals(Tcp.Remote));
            Check(ConnectionReview.ParseArguments([]) is null);
            Check(ConnectionReview.ParseArguments(args[..^1]) is null);
            Check(ConnectionReview.ParseArguments([.. args, "--silent"]) is null);
            foreach (var (index, value) in new (int, string)[]
            {
                (0, "--install"), (1, "0"), (1, "04820"), (1, "-1"), (1, "2147483648"),
                (2, "0"), (2, "+42"), (2, "3155378976000000000"), (3, "0.0.0.0:80"),
                (3, "192.0.2.4:0"), (3, "192.0.2.4:65536"), (4, "[::1]:443"),
                (4, "198.51.100.8:0443"), (4, "example.org:443"), (4, "198.51.100.8:443 extra")
            })
            {
                var changed = args.ToArray();
                changed[index] = value;
                Check(ConnectionReview.ParseArguments(changed) is null);
            }
        });

        run("TCP matching rejects stale owners, ambiguous rows and restricted connections", () =>
        {
            var row = new TcpEndpointRow(Tcp.Local.Address, Tcp.Local.Port, Tcp.Remote.Address,
                Tcp.Remote.Port, MibTcpState.Established, App.Pid);
            Check(Tcp.Matches([row with { LocalPort = 50000 }, row]));
            Check(!Tcp.Matches([]));
            Check(!Tcp.Matches([row, row]));
            Check(!Tcp.Matches([row, row with { Pid = 9900 }]));
            Check(!Tcp.Matches([row with { Pid = 9900 }]));
            Check(!Tcp.Matches([row with { RemotePort = 80 }]));
            Check(!Tcp.Matches([row with { LocalAddress = IPAddress.Loopback }]));
            Check(!Tcp.Matches([row with { State = MibTcpState.TimeWait }]));
            Check(!Tcp.Matches([row with { IsIPv6 = true }]));
            foreach (var restricted in new[]
            {
                Tcp with { Owner = App with { StartedUtcTicks = 0 } },
                Tcp with { Owner = App with { Restriction = "Read only" } },
                Tcp with { State = nameof(MibTcpState.Closed) },
                Tcp with { IsIPv6 = true },
                Tcp with { Remote = new IPEndPoint(IPAddress.IPv6Loopback, 443) },
            })
            {
                Check(restricted.Restriction is not null && !restricted.Matches([row]));
                try { restricted.ToArguments(); }
                catch (InvalidOperationException) { continue; }
                throw new InvalidOperationException("Read-only row produced a disconnect request.");
            }
        });

        run("Process list search and refresh never select a reused PID", () => OnSta(() =>
        {
            var blocked = App with { Pid = 1000, Name = "Blocked", Path = "", Restriction = "Read only" };
            DesktopProcess[] rows = [App, blocked];
            bool fail = false;
            using var form = new ActivityForm(() => fail ? throw new IOException() : rows);
            var (list, search, action) = Open(form);
            Check(action.Text == "End process" && list.Items.Count == 2);
            list.Items[0].Selected = true;
            Check(!action.Enabled && Find<Label>(form, "ActivityStatus").Text == blocked.Restriction);
            search.Text = "EXAMPLE";
            Check(list.Items.Count == 1 && list.SelectedItems.Count == 0 && !action.Enabled);
            list.Items[0].Selected = true;
            Check(action.Enabled && Find<TextBox>(form, "ActivityDetails").Text == App.Path);
            search.Clear();
            rows = [App with { WorkingSetBytes = 10485760 }];
            Refresh(form);
            Check(action.Enabled && list.SelectedItems.Count == 1);
            rows = [App with { StartedUtcTicks = App.StartedUtcTicks + 1 }];
            Refresh(form);
            Check(list.SelectedItems.Count == 0 && !action.Enabled);
            list.Items[0].Selected = true;
            fail = true;
            Refresh(form);
            Check(list.Items.Count == 0 && !action.Enabled);
            form.Close();
        }));

        run("Connection list selection requires the same owner and both endpoints", () => OnSta(() =>
        {
            ConnectionReview[] rows = [Tcp];
            using var form = new ActivityForm(() => rows);
            var (list, search, action) = Open(form);
            Check(action.Text == "Disconnect");
            search.Text = "198.51.100.8";
            Check(list.Items.Count == 1);
            list.Items[0].Selected = true;
            Check(action.Enabled);
            Check(Find<TextBox>(form, "ActivityDetails").Text.Contains(Tcp.Remote.ToString()));
            rows = [Tcp with { Remote = new IPEndPoint(Tcp.Remote.Address, 80) }];
            Refresh(form);
            Check(list.Items.Count == 1 && list.SelectedItems.Count == 0 && !action.Enabled);
            list.Items[0].Selected = true;
            rows = [rows[0] with { Owner = App with { Pid = 9999 } }];
            Refresh(form);
            Check(!action.Enabled && list.SelectedItems.Count == 0);
            rows = [Tcp with { IsIPv6 = true }];
            Refresh(form);
            list.Items[0].Selected = true;
            Check(!action.Enabled && Find<Label>(form, "ActivityStatus").Text == rows[0].Restriction);
            form.Close();
        }));
    }

    private static T Find<T>(Form form, string name) where T : Control =>
        (T)form.Controls.Find(name, true).Single();

    private static (ListView, TextBox, Button) Open(ActivityForm form)
    {
        form.ShowInTaskbar = false;
        form.Opacity = 0.01;
        form.Size = form.MinimumSize;
        form.Show();
        var list = Find<ListView>(form, "ActivityList");
        var action = Find<Button>(form, "ActivityAction");
        WaitFor(() => list.Items.Count > 0 && list.Enabled);
        Check(!action.Enabled && list.SelectedItems.Count == 0);
        Check(form.CancelButton == Find<Button>(form, "ActivityClose"));
        Check(form.AcceptButton is null);
        return (list, Find<TextBox>(form, "ActivitySearch"), action);
    }

    private static void Refresh(ActivityForm form)
    {
        var refresh = Find<Button>(form, "ActivityRefresh");
        refresh.PerformClick();
        WaitFor(() => refresh.Enabled);
    }

    private static void WaitFor(Func<bool> ready)
    {
        var timer = Stopwatch.StartNew();
        while (!ready())
        {
            if (timer.Elapsed > TimeSpan.FromSeconds(5))
                throw new TimeoutException("Activity list did not finish loading.");
            Application.DoEvents();
            Thread.Sleep(5);
        }
    }

    private static void OnSta(Action test)
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            // Run with a real WinForms message loop so async refresh resumes
            // on the STA even when the first snapshot completes immediately.
            try
            {
                using var context = new ApplicationContext();
                using var dispatcher = new Control();
                dispatcher.CreateControl();
                dispatcher.BeginInvoke(() =>
                {
                    try { test(); }
                    catch (Exception e) { failure = e; }
                    finally { context.ExitThread(); }
                });
                Application.Run(context);
            }
            catch (Exception e) { failure = e; }
        }) { IsBackground = true };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        if (!thread.Join(TimeSpan.FromSeconds(20))) throw new TimeoutException("Activity test timed out.");
        if (failure is not null) throw new InvalidOperationException(failure.Message, failure);
    }

    private static void Check(bool ok, [CallerArgumentExpression(nameof(ok))] string? expression = null)
    {
        if (!ok) throw new InvalidOperationException($"Failed check: {expression}");
    }
}
