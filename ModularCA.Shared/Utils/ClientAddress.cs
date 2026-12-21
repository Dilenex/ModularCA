using System.Net;
using System.Net.Sockets;

namespace ModularCA.Shared.Utils;

/// <summary>
/// Compares client addresses as addresses, not as text. A dual-stack listener reports an IPv4
/// client as the IPv4-mapped IPv6 address <c>::ffff:a.b.c.d</c>, and values stored or put in a
/// token may be in either form; both forms of one IPv4 address compare equal here.
/// </summary>
public static class ClientAddress
{
    /// <summary>The address with an IPv4-mapped IPv6 address unwrapped to IPv4; null stays null.</summary>
    public static IPAddress? Canonical(IPAddress? address)
        => address is { IsIPv4MappedToIPv6: true } ? address.MapToIPv4() : address;

    /// <summary>Parses <paramref name="text"/> as an address in canonical form, or null when it is not one.</summary>
    public static IPAddress? Parse(string? text)
        => !string.IsNullOrWhiteSpace(text) && IPAddress.TryParse(text.Trim(), out var address) ? Canonical(address) : null;

    /// <summary>The canonical text of <paramref name="address"/> (IPv4 for a mapped address), or null.</summary>
    public static string? Text(IPAddress? address) => Canonical(address)?.ToString();

    /// <summary>
    /// The canonical text of the stored address <paramref name="text"/>, or the text as it is when
    /// it does not parse.
    /// </summary>
    public static string? Text(string? text) => Parse(text)?.ToString() ?? text;

    /// <summary>
    /// True when <paramref name="stored"/> parses and is the same address as <paramref name="current"/>,
    /// whichever form each is in.
    /// </summary>
    public static bool Same(string? stored, IPAddress? current)
    {
        var a = Parse(stored);
        var b = Canonical(current);
        return a != null && b != null && a.Equals(b);
    }

    /// <summary>
    /// True when <paramref name="stored"/> parses and shares the /24 (IPv4) or /64 (IPv6) network of
    /// <paramref name="current"/>, whichever form each is in. An IPv4 and a genuine IPv6 address
    /// never share one.
    /// </summary>
    public static bool SameSubnet(string? stored, IPAddress? current)
    {
        var a = Parse(stored);
        var b = Canonical(current);
        if (a == null || b == null || a.AddressFamily != b.AddressFamily) return false;
        var prefixBytes = a.AddressFamily == AddressFamily.InterNetworkV6 ? 8 : 3;
        var aBytes = a.GetAddressBytes();
        var bBytes = b.GetAddressBytes();
        for (var i = 0; i < prefixBytes; i++)
            if (aBytes[i] != bBytes[i]) return false;
        return true;
    }
}
