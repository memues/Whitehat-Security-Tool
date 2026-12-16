// SPDX-License-Identifier: MIT
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;

namespace WhitehatSecurity.Core;

/// <summary>One local, count-only snapshot. A full batch may omit older events.</summary>
public sealed record SecurityLogSummary(
    int RemoteLogons, int FailedLogons, int AccountsCreated, bool LimitReached)
{
    private const int Limit = 500;
    private static readonly TimeSpan Budget = TimeSpan.FromSeconds(10);
    private static int _reading;

    // Filter the successful logons in the Windows query itself. The application
    // needs only the event ID, never a rendered message, XML or event payload.
    private const string Query =
        "*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and " +
        "TimeCreated[timediff(@SystemTime) >= 0 and timediff(@SystemTime) <= 86400000]] " +
        "and (System[EventID=4625 or EventID=4720] or " +
        "(System[EventID=4624] and EventData[Data[@Name='LogonType']='10']))]";

    public static bool IsAccessDenied(Exception error) =>
        error is Win32Exception { NativeErrorCode: 5 }
        || error.HResult == unchecked((int)0x80070005); // E_ACCESSDENIED

    public static Task<SecurityLogSummary> ReadAsync()
    {
        // Opening the native reader has no timeout parameter. Bound the caller's
        // wait too, and never queue a second native read behind a stalled one.
        if (Interlocked.CompareExchange(ref _reading, 1, 0) != 0)
            throw new InvalidOperationException("A Security log query is still running.");
        var clock = Stopwatch.StartNew();
        var operation = Task.Run(() =>
        {
            try { return ReadCore(clock); }
            finally { Volatile.Write(ref _reading, 0); }
        });
        // Preserve the original exception, including access denial, for the UI.
        return operation.WaitAsync(Budget);
    }

    private static SecurityLogSummary ReadCore(Stopwatch clock)
    {
        var query = new EventLogQuery("Security", PathType.LogName, Query)
        {
            ReverseDirection = true,
            TolerateQueryErrors = false,
        };
        using var reader = new EventLogReader(query) { BatchSize = 50 };
        return Count(() =>
        {
            var remaining = Budget - clock.Elapsed;
            if (remaining < TimeSpan.FromMilliseconds(1)) throw new TimeoutException();
            using var entry = reader.ReadEvent(remaining);
            if (clock.Elapsed >= Budget) throw new TimeoutException();
            return entry?.Id;
        });
    }

    internal static SecurityLogSummary Count(Func<int?> readNextId)
    {
        int remote = 0, failed = 0, created = 0;
        for (int i = 0; i < Limit; i++)
        {
            switch (readNextId())
            {
                case null: return new SecurityLogSummary(remote, failed, created, false);
                case 4624: remote++; break;
                case 4625: failed++; break;
                case 4720: created++; break;
                default: throw new InvalidDataException("Unexpected Security event type.");
            }
        }
        return new SecurityLogSummary(remote, failed, created, true);
    }
}
