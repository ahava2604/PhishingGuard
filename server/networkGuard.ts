import dns from 'node:dns/promises';
import net from 'node:net';

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    result = (result << 8) | n;
  }
  return result >>> 0;
}

function inCidr4(ipInt: number, baseStr: string, prefixLen: number): boolean {
  const base = ipv4ToInt(baseStr);
  if (base === null) return false;
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipInt & mask) === (base & mask);
}

export function isPublicIpv4(ip: string): boolean {
  const ipInt = ipv4ToInt(ip);
  if (ipInt === null) return false;

  const blockedRanges: Array<[string, number]> = [
    ['0.0.0.0', 8],       // Current network
    ['10.0.0.0', 8],      // RFC 1918 private
    ['100.64.0.0', 10],   // CGNAT RFC 6598
    ['127.0.0.0', 8],     // Loopback
    ['169.254.0.0', 16],  // Link-local / Cloud metadata
    ['172.16.0.0', 12],   // RFC 1918 private
    ['192.0.0.0', 24],    // IETF protocol assignments
    ['192.0.2.0', 24],    // TEST-NET-1
    ['192.168.0.0', 16],  // RFC 1918 private
    ['198.18.0.0', 15],   // Benchmarking
    ['198.51.100.0', 24], // TEST-NET-2
    ['203.0.113.0', 24],  // TEST-NET-3
    ['224.0.0.0', 4],     // Multicast
    ['240.0.0.0', 4],     // Reserved / Broadcast
  ];

  for (const [base, prefix] of blockedRanges) {
    if (inCidr4(ipInt, base, prefix)) return false;
  }
  return true;
}

export function isPublicIpv6(ip: string): boolean {
  const lower = ip.toLowerCase().split('%')[0];
  if (!net.isIPv6(lower)) return false;

  if (lower === '::' || lower === '::1') return false;
  if (lower.startsWith('::ffff:')) {
    const mapped = lower.slice(7);
    if (net.isIPv4(mapped)) return isPublicIpv4(mapped);
  }
  // Unique local fc00::/7 (fc.. or fd..)
  if (/^f[cd][0-9a-f]{2}:/i.test(lower) || /^f[cd][0-9a-f]{0,2}$/i.test(lower.split(':')[0] || '')) {
    return false;
  }
  // Link-local fe80::/10
  if (/^fe[89ab][0-9a-f]:/i.test(lower)) return false;
  // Multicast ff00::/8
  if (/^ff[0-9a-f]{2}:/i.test(lower)) return false;
  // Documentation 2001:db8::/32
  if (lower.startsWith('2001:db8:')) return false;

  return true;
}

export function isPublicIp(ip: string): boolean {
  const clean = ip.replace(/^\[|\]$/g, '').trim();
  if (net.isIPv4(clean)) return isPublicIpv4(clean);
  if (net.isIPv6(clean)) return isPublicIpv6(clean);
  return false;
}

export async function verifyPublicFetchTarget(
  rawUrl: string
): Promise<{ safe: boolean; reason?: string; resolvedIps?: string[] }> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { safe: false, reason: 'Invalid URL syntax' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { safe: false, reason: `Unsupported URL scheme "${parsed.protocol}"` };
  }

  if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
    return { safe: false, reason: `Non-standard port "${parsed.port}" blocked by SSRF policy` };
  }

  const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.arpa')
  ) {
    return { safe: false, reason: `Internal or reserved hostname "${host}" blocked by SSRF policy` };
  }

  if (net.isIP(host)) {
    if (!isPublicIp(host)) {
      return { safe: false, reason: `Non-public IP address "${host}" blocked by SSRF policy` };
    }
    return { safe: true, resolvedIps: [host] };
  }

  try {
    const records = await dns.lookup(host, { all: true });
    if (!records.length) {
      return { safe: false, reason: 'Domain did not resolve to any IP address' };
    }
    const ips = records.map((r) => r.address);
    for (const ip of ips) {
      if (!isPublicIp(ip)) {
        return {
          safe: false,
          reason: `Resolved IP "${ip}" is private/reserved and blocked by SSRF policy`,
        };
      }
    }
    return { safe: true, resolvedIps: ips };
  } catch (err) {
    return {
      safe: false,
      reason: `DNS resolution failed before fetch: ${err instanceof Error ? err.message : 'Unknown error'}`,
    };
  }
}
