// SPDX-License-Identifier: MIT

using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Windows.Forms;
using WhitehatSecurity.Core;

namespace WhitehatSecurity.Ui;

public sealed partial class DashboardForm
{
    private Panel BuildAiThreatsPage()
    {
        var page = new Panel { BackColor = Theme.Bg };
        AddPageHeader(page, "Behavioural scan",
            "Check for hidden processes, suspicious memory use and vulnerable drivers.");

        var status = new SurfacePanel { Top = 76, Height = 72 };
        var icon = Theme.Icon("\uE721", Theme.Accent, 18);
        icon.Location = new Point(16, 22);
        var scan = new Button { Text = "Scan now", Size = new Size(128, 36) };
        Theme.StyleButton(scan, primary: true);
        scan.Click += OnAiScanClick;
        _aiStatusLabel.Text = "Ready to scan";
        _aiStatusLabel.Font = Theme.Semibold(11);
        _aiStatusLabel.ForeColor = Theme.TextMain;
        _aiStatusLabel.TextAlign = ContentAlignment.MiddleLeft;
        _aiStatusLabel.AutoEllipsis = true;
        _aiStatusLabel.UseMnemonic = false;
        status.Controls.AddRange(new Control[] { icon, _aiStatusLabel, scan });
        status.Resize += (_, _) =>
        {
            scan.Location = new Point(status.ClientSize.Width - scan.Width - 18, 18);
            _aiStatusLabel.SetBounds(60, 8, Math.Max(1, scan.Left - 76), 56);
        };
        page.Controls.Add(status);
        FitToParent(status, 0);

        page.Controls.Add(new Label
        {
            Text = "Findings",
            Font = Theme.SectionTitle(),
            ForeColor = Theme.TextMain,
            AutoSize = true,
            Location = new Point(0, 168),
        });
        _aiResultsList.Top = 200;
        _aiResultsList.AccessibleName = "Behavioural scan findings";
        _aiResultsList.Columns.Add("Engine", 138);
        _aiResultsList.Columns.Add("Severity", 98);
        _aiResultsList.Columns.Add("Title");
        _aiResultsList.Columns.Add("Message");
        _aiResultsList.ClientSizeChanged += (_, _) =>
        {
            var space = _aiResultsList.ClientSize.Width - _aiResultsList.Columns[0].Width
                - _aiResultsList.Columns[1].Width;
            var title = Math.Max(140, space * 2 / 5);
            _aiResultsList.Columns[2].Width = title;
            _aiResultsList.Columns[3].Width = Math.Max(180, space - title);
        };
        page.Controls.Add(_aiResultsList);
        FitToParent(_aiResultsList, 0, 0);
        return page;
    }

    private Panel BuildLogsPage()
    {
        var page = new Panel { BackColor = Theme.Bg };
        AddPageHeader(page, "Log files",
            "Open a file in Notepad. Logs older than 30 days are removed at startup.");

        var search = new TextBox();
        var searchBox = Theme.SearchBox(search, "Filter by file name");
        searchBox.Top = 76;
        var count = new Label
        {
            Font = Theme.Body(),
            ForeColor = Theme.TextDim,
            TextAlign = ContentAlignment.MiddleRight,
        };
        var refresh = new Button { Text = "Refresh", Size = new Size(100, 34) };
        Theme.StyleButton(refresh);
        var logs = new DashboardList
        {
            Top = 126,
            AccessibleName = "Log files, newest first. Press Enter to open in Notepad.",
            SeverityColumn = -1,
        };
        logs.Columns.Add("File name");
        logs.Columns.Add("Last modified", 190);
        logs.Columns.Add("Size", 110);
        logs.ClientSizeChanged += (_, _) =>
        {
            logs.Columns[0].Width = Math.Max(160,
                logs.ClientSize.Width - logs.Columns[1].Width - logs.Columns[2].Width);
        };
        page.Controls.AddRange(new Control[] { searchBox, count, refresh, logs });
        FitToParent(logs, 0, 0);
        page.Resize += (_, _) =>
        {
            refresh.Location = new Point(page.ClientSize.Width - refresh.Width, 76);
            count.SetBounds(refresh.Left - 150, 76, 134, 34);
            searchBox.Width = Math.Clamp(count.Left - 12, 120, 360);
        };

        // Cache the directory snapshot. Typing in the filter never hits the disk.
        var files = new List<ListViewItem>();
        string empty = "";
        void FilterFiles()
        {
            var query = search.Text.Trim();
            logs.BeginUpdate();
            try
            {
                logs.Items.Clear();
                logs.EmptyMessage = files.Count == 0 ? empty : "No files match this name.";
                foreach (var file in files)
                    if (file.Text.Contains(query, StringComparison.OrdinalIgnoreCase))
                        logs.Items.Add(file);
            }
            finally { logs.EndUpdate(); }
            var n = logs.Items.Count;
            count.Text = n == 1 ? "1 file" : $"{n:N0} files";
        }

        void ReadFiles()
        {
            files.Clear();
            empty = "No log files yet.";
            try
            {
                var directory = new DirectoryInfo(Paths.LogsDir);
                foreach (var file in directory.EnumerateFiles("*.log").OrderByDescending(f => f.LastWriteTime))
                {
                    var row = new ListViewItem(file.Name) { Tag = file.FullName, ToolTipText = file.Name };
                    row.SubItems.Add(file.LastWriteTime.ToString("yyyy-MM-dd HH:mm"));
                    row.SubItems.Add(FormatFileSize(file.Length));
                    files.Add(row);
                }
            }
            catch (DirectoryNotFoundException) { /* No files on first run. */ }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                empty = "The log folder could not be read.";
            }
            FilterFiles();
        }

        void OpenFile(ListViewItem? item)
        {
            if (item?.Tag is not string path) return;
            logs.Tag = path;
            OnOpenFileClick(logs, EventArgs.Empty);
        }
        logs.MouseMove += (_, e) =>
            logs.Cursor = logs.HitTest(e.Location).Item is null ? Cursors.Default : Cursors.Hand;
        logs.MouseClick += (_, e) =>
        {
            if (e.Button == MouseButtons.Left) OpenFile(logs.HitTest(e.Location).Item);
        };
        logs.KeyDown += (_, e) =>
        {
            if (e.KeyCode != Keys.Enter || logs.SelectedItems.Count != 1) return;
            e.SuppressKeyPress = true;
            OpenFile(logs.SelectedItems[0]);
        };
        search.TextChanged += (_, _) => FilterFiles();
        refresh.Click += (_, _) => ReadFiles();
        ReadFiles();
        return page;
    }

    private static string FormatFileSize(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        if (bytes < 1024 * 1024) return $"{bytes / 1024.0:F1} KB";
        if (bytes < 1024 * 1024 * 1024) return $"{bytes / (1024.0 * 1024):F1} MB";
        return $"{bytes / (1024.0 * 1024 * 1024):F2} GB";
    }

    private Panel BuildConsolePage()
    {
        var page = new Panel { BackColor = Theme.Bg };
        AddPageHeader(page, "Console", "Live messages and alerts from this session.");
        var clear = new Button { Text = "Clear", Size = new Size(88, 34) };
        var save = new Button { Text = "Save to file", Size = new Size(114, 34) };
        Theme.StyleButton(clear);
        Theme.StyleButton(save, primary: true);
        clear.Click += OnClearConsoleClick;
        save.Click += OnSaveConsoleClick;

        _consoleAutoScroll.Text = "Auto-scroll";
        _consoleAutoScroll.Location = new Point(0, 76);
        _consoleAutoScroll.Size = new Size(112, 34);
        _consoleAutoScroll.Checked = true;
        _consoleAutoScroll.ForeColor = Theme.TextMain;
        _consoleAutoScroll.Font = Theme.Body();
        _consoleAutoScroll.Cursor = Cursors.Hand;
        _consoleDroppedLabel.Font = Theme.Body(9);
        _consoleDroppedLabel.ForeColor = Theme.Orange;
        _consoleDroppedLabel.TextAlign = ContentAlignment.MiddleLeft;
        _consoleDroppedLabel.AutoEllipsis = true;
        page.Controls.AddRange(new Control[] { _consoleAutoScroll, _consoleDroppedLabel, clear, save });
        page.Resize += (_, _) =>
        {
            save.Location = new Point(page.ClientSize.Width - save.Width, 76);
            clear.Location = new Point(save.Left - clear.Width - 10, 76);
            _consoleDroppedLabel.SetBounds(120, 76, Math.Max(1, clear.Left - 130), 34);
        };

        var host = new SurfacePanel { Top = 126, Padding = new Padding(14), BackColor = Theme.ConsoleBg };
        _consoleBox.Dock = DockStyle.Fill;
        _consoleBox.AccessibleName = "Console output";
        _consoleBox.Font = Theme.Mono(10);
        _consoleBox.BackColor = Theme.ConsoleBg;
        _consoleBox.ForeColor = Theme.ConsoleText;
        _consoleBox.ReadOnly = true;
        _consoleBox.WordWrap = true;
        _consoleBox.ScrollBars = RichTextBoxScrollBars.Vertical;
        _consoleBox.BorderStyle = BorderStyle.None;
        var waiting = new Label
        {
            Dock = DockStyle.Fill,
            Text = "Waiting for messages…",
            Font = Theme.Mono(10),
            BackColor = Theme.ConsoleBg,
            ForeColor = Theme.TextDim,
        };
        host.Controls.Add(waiting);
        host.Controls.Add(_consoleBox);
        _consoleBox.TextChanged += (_, _) => waiting.Visible = _consoleBox.TextLength == 0;
        page.Controls.Add(host);
        FitToParent(host, 0, 0);
        return page;
    }
}
