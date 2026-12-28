using System;
using System.Runtime.InteropServices;
using System.Text;

namespace VouchProtocol.Core;

/// <summary>
/// How every text goes to the core: as UTF-8, and whole. The core reads text
/// up to its first zero character, so text that holds one is refused here, and
/// so is text that holds half of a character pair, which UTF-8 cannot carry.
/// Each text parameter of the native calls is marshalled with this class.
/// </summary>
internal sealed class NativeText : ICustomMarshaler
{
    private static readonly NativeText Instance = new();
    private static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static ICustomMarshaler GetInstance(string cookie) => Instance;

    public IntPtr MarshalManagedToNative(object managedObj)
    {
        if (managedObj is null) return IntPtr.Zero;
        string text = (string)managedObj;
        if (text.Contains('\0')) throw new VouchException("text holds a zero character, so it is refused");
        byte[] bytes;
        try
        {
            bytes = Utf8.GetBytes(text);
        }
        catch (EncoderFallbackException)
        {
            throw new VouchException("text is not valid Unicode, so it is refused");
        }
        IntPtr native = Marshal.AllocCoTaskMem(bytes.Length + 1);
        Marshal.Copy(bytes, 0, native, bytes.Length);
        Marshal.WriteByte(native, bytes.Length, 0);
        Array.Clear(bytes);
        return native;
    }

    // The copy can hold a secret (a seed or a key), so it is cleared before it
    // is freed. The text holds no zero character, so the first zero byte is
    // its end.
    public void CleanUpNativeData(IntPtr pNativeData)
    {
        if (pNativeData == IntPtr.Zero) return;
        for (int i = 0; Marshal.ReadByte(pNativeData, i) != 0; i++) Marshal.WriteByte(pNativeData, i, 0);
        Marshal.FreeCoTaskMem(pNativeData);
    }

    public object MarshalNativeToManaged(IntPtr pNativeData) => throw new NotSupportedException();

    public void CleanUpManagedData(object managedObj) { }

    public int GetNativeDataSize() => -1;
}
