# Read Windows USB Network-class inventory and IPv4 routes. Run as a standard user.
[CmdletBinding()]
param(
    [ValidatePattern('\A[0-9A-Fa-f]{4}:[0-9A-Fa-f]{4}\z')]
    [string]$VendorProduct,

    [ValidateRange(1, 16777215)]
    [int]$InterfaceIndex = 1,

    [switch]$SelfTest
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    if (-not ('Hcp.UsbPeerLink' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace Hcp {
    public static class UsbPeerLink {
        private const string NetworkClass = "{4d36e972-e325-11ce-bfc1-08002be10318}";
        private const uint PresentNetworkClass = 0x100 | 0x200;
        private const uint BufferSmall = 0x1A;
        private const uint RegQueryValue = 1, OpenExisting = 1, SoftwareKey = 1;
        private const uint DirectRoute = 3;
        private static readonly Regex UsbDeviceId = new Regex(
            @"\AUSB\\VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})(?:&MI_[0-9A-Fa-f]{2}|&RNDIS|&NCM)?\\[^\\\x00-\x1F]{1,200}\z",
            RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);

        [DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern uint CM_Get_Device_ID_List_SizeW(out uint chars, string filter, uint flags);

        [DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern uint CM_Get_Device_ID_ListW(string filter, [Out] char[] buffer, uint chars, uint flags);

        [DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern uint CM_Locate_DevNodeW(out uint instance, string id, uint flags);

        [DllImport("cfgmgr32.dll", ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern uint CM_Open_DevNode_Key(uint device, uint access, uint profile, uint disposition, out IntPtr key, uint flags);

        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int RegQueryValueExW(IntPtr key, string value, IntPtr reserved, out uint kind, [Out] byte[] data, ref uint bytes);

        [DllImport("advapi32.dll", ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int RegCloseKey(IntPtr key);

        [StructLayout(LayoutKind.Sequential)]
        private struct Ipv4Route {
            public uint Destination, Mask, Policy, NextHop, Interface, Type, Protocol, Age, Asn;
            public uint Metric1, Metric2, Metric3, Metric4, Metric5;
        }

        [DllImport("iphlpapi.dll", ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern uint GetBestRoute(uint destination, uint source, out Ipv4Route route);

        public sealed class Link {
            public string schema { get { return "hcp.usb-peer-link.v1"; } }
            public int interface_index { get; set; }
            public string source_ipv4 { get; set; }
            public string peer_ipv4 { get; set; }
            public int prefix_length { get; set; }
            public string vid { get; set; }
            public string pid { get; set; }
        }

        private static string[] PresentNetworks() {
            for (int attempt = 0; attempt < 3; attempt++) {
                uint chars;
                if (CM_Get_Device_ID_List_SizeW(out chars, NetworkClass, PresentNetworkClass) != 0 || chars == 0 || chars > 65536)
                    throw new InvalidOperationException("Unable to read the Windows network device inventory.");
                var buffer = new char[(int)chars];
                uint status = CM_Get_Device_ID_ListW(NetworkClass, buffer, chars, PresentNetworkClass);
                if (status == BufferSmall) continue;
                if (status != 0) break;
                if (buffer[0] == '\0') return new string[0];
                string list = new string(buffer);
                int end = list.IndexOf("\0\0", StringComparison.Ordinal);
                if (end >= 0) return list.Substring(0, end).Split('\0');
                break;
            }
            throw new InvalidOperationException("Windows network device inventory did not stabilize. Retry with the USB cable connected.");
        }

        private static Guid ReadInterfaceGuid(string instance) {
            uint node;
            IntPtr key;
            if (CM_Locate_DevNodeW(out node, instance, 0) != 0 ||
                CM_Open_DevNode_Key(node, RegQueryValue, 0, OpenExisting, out key, SoftwareKey) != 0)
                throw new InvalidOperationException("Cannot read the present USB network driver's interface identifier. Wait for driver setup and retry.");
            try {
                var bytes = new byte[80];
                uint size = (uint)bytes.Length, kind;
                int status = RegQueryValueExW(key, "NetCfgInstanceId", IntPtr.Zero, out kind, bytes, ref size);
                if (status == 0 && kind == 1 && (size == 74 || size == 78) && bytes[size - 2] == 0 && bytes[size - 1] == 0) {
                    Guid id;
                    if (Guid.TryParseExact(Encoding.Unicode.GetString(bytes, 0, (int)size - 2), size == 78 ? "B" : "D", out id))
                        return id;
                }
                throw new InvalidOperationException("Windows did not expose an exact interface GUID for the USB network driver.");
            } finally {
                RegCloseKey(key);
            }
        }

        private static uint NetworkValue(IPAddress ip) {
            byte[] bytes = ip.GetAddressBytes();
            return ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
        }

        private static int PrivatePrefix(uint ip) {
            if ((ip & 0xFF000000u) == 0x0A000000u) return 8;
            if ((ip & 0xFFF00000u) == 0xAC100000u) return 12;
            if ((ip & 0xFFFF0000u) == 0xC0A80000u) return 16;
            return 0;
        }

        private static int LinkPrefix(IPAddress local, IPAddress peer, IPAddress subnetMask) {
            if (local.AddressFamily != AddressFamily.InterNetwork || peer.AddressFamily != AddressFamily.InterNetwork ||
                subnetMask == null || subnetMask.AddressFamily != AddressFamily.InterNetwork) return 0;
            uint source = NetworkValue(local), target = NetworkValue(peer), mask = NetworkValue(subnetMask);
            uint hostMask = ~mask;
            int privatePrefix = PrivatePrefix(source);
            if (privatePrefix == 0 || PrivatePrefix(target) != privatePrefix || source == target ||
                (source & mask) != (target & mask) || (hostMask & (hostMask + 1)) != 0 || hostMask < 3 ||
                (source & hostMask) == 0 || (source & hostMask) == hostMask ||
                (target & hostMask) == 0 || (target & hostMask) == hostMask) return 0;
            int hostBits = 0;
            for (uint bit = hostMask; bit != 0; bit >>= 1) hostBits++;
            return 32 - hostBits >= privatePrefix ? 32 - hostBits : 0;
        }

        private static bool HasDirectRoute(IPAddress source, IPAddress peer, int index) {
            Ipv4Route route;
            uint destination = BitConverter.ToUInt32(peer.GetAddressBytes(), 0);
            return GetBestRoute(destination, BitConverter.ToUInt32(source.GetAddressBytes(), 0), out route) == 0 &&
                route.Interface == (uint)index && route.Type == DirectRoute && route.NextHop == 0 &&
                route.Mask != 0 && (destination & route.Mask) == route.Destination;
        }

        public static Link[] Discover(string filter, int requestedIndex) {
            var links = new List<Link>();
            NetworkInterface[] interfaces = NetworkInterface.GetAllNetworkInterfaces();
            foreach (string instance in PresentNetworks()) {
                Match device = UsbDeviceId.Match(instance);
                if (!device.Success) continue;
                string vid = device.Groups[1].Value.ToUpperInvariant(), pid = device.Groups[2].Value.ToUpperInvariant();
                if (!String.IsNullOrEmpty(filter) && !String.Equals(vid + ":" + pid, filter, StringComparison.OrdinalIgnoreCase)) continue;
                Guid nodeGuid = ReadInterfaceGuid(instance);
                foreach (NetworkInterface iface in interfaces) {
                    Guid ifaceGuid;
                    if (!Guid.TryParse(iface.Id, out ifaceGuid) || nodeGuid != ifaceGuid ||
                        iface.OperationalStatus != OperationalStatus.Up || !iface.Supports(NetworkInterfaceComponent.IPv4)) continue;
                    IPInterfaceProperties properties = iface.GetIPProperties();
                    int index = properties.GetIPv4Properties().Index;
                    if (index < 1 || index > 16777215 || (requestedIndex != 0 && requestedIndex != index)) continue;
                    foreach (UnicastIPAddressInformation address in properties.UnicastAddresses) {
                        if (address.Address.AddressFamily != AddressFamily.InterNetwork ||
                            address.DuplicateAddressDetectionState != DuplicateAddressDetectionState.Preferred) continue;
                        foreach (GatewayIPAddressInformation gateway in properties.GatewayAddresses) {
                            int prefix = LinkPrefix(address.Address, gateway.Address, address.IPv4Mask);
                            if (prefix == 0 || !HasDirectRoute(address.Address, gateway.Address, index)) continue;
                            links.Add(new Link {
                                interface_index = index, prefix_length = prefix, vid = vid, pid = pid,
                                source_ipv4 = address.Address.ToString(), peer_ipv4 = gateway.Address.ToString()
                            });
                        }
                    }
                }
            }
            return links.ToArray();
        }

        public static bool SelfTest() {
            var local = IPAddress.Parse("192.168.42.17");
            var mask = IPAddress.Parse("255.255.255.0");
            return LinkPrefix(local, IPAddress.Parse("192.168.42.1"), mask) == 24 &&
                LinkPrefix(local, IPAddress.Parse("192.168.43.1"), mask) == 0 &&
                LinkPrefix(local, IPAddress.Parse("192.168.42.255"), mask) == 0 &&
                LinkPrefix(local, local, mask) == 0 &&
                LinkPrefix(local, IPAddress.Parse("192.168.42.1"), IPAddress.Parse("255.255.0.255")) == 0 &&
                LinkPrefix(IPAddress.Parse("8.8.8.2"), IPAddress.Parse("8.8.8.1"), mask) == 0;
        }
    }
}
'@
    }

    if ($SelfTest) {
        if (-not [Hcp.UsbPeerLink]::SelfTest()) { throw 'Private on-link address validation failed.' }
        Write-Output 'USB_PEER_LINK_SELF_TEST=PASS'
        return
    }

    $requestedIndex = 0
    if ($PSBoundParameters.ContainsKey('InterfaceIndex')) { $requestedIndex = $InterfaceIndex }
    $links = @([Hcp.UsbPeerLink]::Discover($VendorProduct, $requestedIndex))
    if ($links.Count -eq 0) {
        throw 'No active USB network adapter with a private IPv4 address and an on-link gateway. Enable USB tethering on the phone, let Windows assign an address, and retry.'
    }
    if ($links.Count -ne 1) {
        throw 'Multiple USB routes match. Select one using -VendorProduct VID:PID or -InterfaceIndex, or disconnect the extra USB network adapter.'
    }
    $links[0] | ConvertTo-Json -Compress
} catch {
    throw $_.Exception.GetBaseException().Message
}
