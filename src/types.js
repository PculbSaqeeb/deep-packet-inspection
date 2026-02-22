/**
 * @file types.js
 * @description Core types, enums, and constants for the Packet Analyzer.
 */

const AppType = {
  UNKNOWN: 0,
  HTTP: 1,
  HTTPS: 2,
  DNS: 3,
  TLS: 4,
  QUIC: 5,
  GOOGLE: 6,
  FACEBOOK: 7,
  YOUTUBE: 8,
  TWITTER: 9,
  INSTAGRAM: 10,
  NETFLIX: 11,
  AMAZON: 12,
  MICROSOFT: 13,
  APPLE: 14,
  WHATSAPP: 15,
  TELEGRAM: 16,
  TIKTOK: 17,
  SPOTIFY: 18,
  ZOOM: 19,
  DISCORD: 20,
  GITHUB: 21,
  CLOUDFLARE: 22,
  APP_COUNT: 23,
};

const appTypeToStringMap = {
  [AppType.UNKNOWN]: "UNKNOWN",
  [AppType.HTTP]: "HTTP",
  [AppType.HTTPS]: "HTTPS",
  [AppType.DNS]: "DNS",
  [AppType.TLS]: "TLS",
  [AppType.QUIC]: "QUIC",
  [AppType.GOOGLE]: "Google",
  [AppType.FACEBOOK]: "Facebook",
  [AppType.YOUTUBE]: "YouTube",
  [AppType.TWITTER]: "Twitter",
  [AppType.INSTAGRAM]: "Instagram",
  [AppType.NETFLIX]: "Netflix",
  [AppType.AMAZON]: "Amazon",
  [AppType.MICROSOFT]: "Microsoft",
  [AppType.APPLE]: "Apple",
  [AppType.WHATSAPP]: "WhatsApp",
  [AppType.TELEGRAM]: "Telegram",
  [AppType.TIKTOK]: "TikTok",
  [AppType.SPOTIFY]: "Spotify",
  [AppType.ZOOM]: "Zoom",
  [AppType.DISCORD]: "Discord",
  [AppType.GITHUB]: "GitHub",
  [AppType.CLOUDFLARE]: "Cloudflare",
};

function appTypeToString(type) {
  return appTypeToStringMap[type] || "UNKNOWN";
}

const sniToAppEnumMap = {
  "google.com": AppType.GOOGLE,
  "facebook.com": AppType.FACEBOOK,
  "youtube.com": AppType.YOUTUBE,
  "twitter.com": AppType.TWITTER,
  "instagram.com": AppType.INSTAGRAM,
  "netflix.com": AppType.NETFLIX,
  "amazon.com": AppType.AMAZON,
  "microsoft.com": AppType.MICROSOFT,
  "apple.com": AppType.APPLE,
  "whatsapp.com": AppType.WHATSAPP,
  "telegram.org": AppType.TELEGRAM,
  "tiktok.com": AppType.TIKTOK,
  "spotify.com": AppType.SPOTIFY,
  "zoom.us": AppType.ZOOM,
  "discord.com": AppType.DISCORD,
  "github.com": AppType.GITHUB,
  "cloudflare.com": AppType.CLOUDFLARE,
};

function sniToAppType(sni) {
  if (!sni) return AppType.UNKNOWN;
  const lowerSni = sni.toLowerCase();
  for (const [domain, type] of Object.entries(sniToAppEnumMap)) {
    if (lowerSni.endsWith(domain)) return type;
  }
  return AppType.UNKNOWN;
}

const ConnectionState = {
  NEW: "NEW",
  ESTABLISHED: "ESTABLISHED",
  CLASSIFIED: "CLASSIFIED",
  BLOCKED: "BLOCKED",
  CLOSED: "CLOSED",
};

const PacketAction = {
  FORWARD: "FORWARD",
  DROP: "DROP",
  INSPECT: "INSPECT",
  LOG_ONLY: "LOG_ONLY",
};

const Protocol = {
  ICMP: 1,
  TCP: 6,
  UDP: 17,
};

const EtherType = {
  IPv4: 0x0800,
  IPv6: 0x86dd,
  ARP: 0x0806,
};

const TCPFlags = {
  FIN: 0x01,
  SYN: 0x02,
  RST: 0x04,
  PSH: 0x08,
  ACK: 0x10,
  URG: 0x20,
};

module.exports = {
  AppType,
  appTypeToString,
  sniToAppType,
  ConnectionState,
  PacketAction,
  Protocol,
  EtherType,
  TCPFlags,
};
