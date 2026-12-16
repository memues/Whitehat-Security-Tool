// SPDX-License-Identifier: MIT

using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace WhitehatSecurity.Core;

internal static class Tpm2Status
{
    // TBS_CONTEXT_PARAMS2, see tbs.h. Do not request raw access.
    [StructLayout(LayoutKind.Sequential)]
    private struct ContextParams
    {
        public uint Version;
        public uint Flags;
    }

    [DllImport("tbs.dll", ExactSpelling = true)]
    private static extern uint Tbsi_Context_Create(in ContextParams parameters, out IntPtr context);

    [DllImport("tbs.dll", ExactSpelling = true)]
    private static extern uint Tbsip_Context_Close(IntPtr context);

    [DllImport("tbs.dll", ExactSpelling = true)]
    private static extern uint Tbsip_Submit_Command(
        IntPtr context, uint locality, uint priority, [In] byte[] command, uint commandSize,
        [Out] byte[] response, ref uint responseSize);

    public static bool HasEnabledHierarchies()
    {
        var parameters = new ContextParams { Version = 2, Flags = 1u << 2 }; // includeTpm20
        if (Tbsi_Context_Create(in parameters, out var context) != 0 || context == IntPtr.Zero)
            return false;

        try
        {
            // TPM 2.0 Part 3, GetCapability. Read only TPMA_STARTUP_CLEAR.
            // No authorization session, keys, or persistent TPM changes.
            byte[] command =
            [
                0x80, 0x01,                 // TPM_ST_NO_SESSIONS
                0, 0, 0, 22,                // command size
                0, 0, 1, 0x7A,              // TPM_CC_GetCapability
                0, 0, 0, 6,                 // TPM_CAP_TPM_PROPERTIES
                0, 0, 2, 1,                 // TPM_PT_STARTUP_CLEAR
                0, 0, 0, 1,                 // one property
            ];
            byte[] response = new byte[27];
            uint size = (uint)response.Length;
            const uint normalPriority = 200;
            return Tbsip_Submit_Command(context, 0, normalPriority, command, (uint)command.Length,
                       response, ref size) == 0
                   && size == response.Length
                   && HasEnabledHierarchies(response);
        }
        finally { Tbsip_Context_Close(context); }
    }

    // A successful TBS call can still contain a TPM error. Never infer "On"
    // from device presence, an incomplete reply or a different property.
    internal static bool HasEnabledHierarchies(ReadOnlySpan<byte> response)
    {
        const uint storageAndEndorsement = (1u << 1) | (1u << 2);
        return response.Length == 27
            && BinaryPrimitives.ReadUInt16BigEndian(response) == 0x8001
            && BinaryPrimitives.ReadUInt32BigEndian(response[2..]) == response.Length
            && BinaryPrimitives.ReadUInt32BigEndian(response[6..]) == 0
            && response[10] <= 1 // moreData
            && BinaryPrimitives.ReadUInt32BigEndian(response[11..]) == 6
            && BinaryPrimitives.ReadUInt32BigEndian(response[15..]) == 1
            && BinaryPrimitives.ReadUInt32BigEndian(response[19..]) == 0x201
            && (BinaryPrimitives.ReadUInt32BigEndian(response[23..]) & storageAndEndorsement)
                == storageAndEndorsement;
    }
}
