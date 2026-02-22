/**
 * @file packet_parser.js
 * @description Class to parse raw network packets.
 */

const { Protocol, EtherType, TCPFlags } = require("./types");

class PacketParser {
  /**
   * Parse a raw packet buffer.
   * @param {object} raw - { header, data }
   * @returns {object|null} Parsed packet object or null if parsing failed.
   */
  static parse(raw) {
    const data = raw.data;
    const len = data.length;
    let offset = 0;

    const parsed = {
      timestamp_sec: raw.header.ts_sec,
      timestamp_usec: raw.header.ts_usec,
      has_ip: false,
      has_tcp: false,
      has_udp: false,
      payload_length: 0,
      payload_data: null,
    };

    // Parse Ethernet Header (14 bytes)
    if (len < 14) return null;
    parsed.dest_mac = this.macToString(data.slice(0, 6));
    parsed.src_mac = this.macToString(data.slice(6, 12));
    parsed.ether_type = data.readUInt16BE(12);
    offset = 14;

    // Parse IP Layer
    if (parsed.ether_type === EtherType.IPv4) {
      if (len < offset + 20) return null;

      const version_ihl = data[offset];
      parsed.ip_version = (version_ihl >> 4) & 0x0f;
      const ihl = version_ihl & 0x0f;
      const ip_header_len = ihl * 4;

      if (parsed.ip_version !== 4 || len < offset + ip_header_len) return null;

      parsed.ttl = data[offset + 8];
      parsed.protocol = data[offset + 9];

      // Source IP (bytes 12-15) - stored in network byte order in C++,
      // but we parse it into a friendly string here.
      parsed.src_ip = this.ipToString(data.readUInt32LE(offset + 12));
      parsed.dest_ip = this.ipToString(data.readUInt32LE(offset + 16));

      parsed.has_ip = true;
      offset += ip_header_len;

      // Parse Transport Layer
      if (parsed.protocol === Protocol.TCP) {
        if (len < offset + 20) return null;

        parsed.src_port = data.readUInt16BE(offset);
        parsed.dest_port = data.readUInt16BE(offset + 2);
        parsed.seq_number = data.readUInt32BE(offset + 4);
        parsed.ack_number = data.readUInt32BE(offset + 8);

        const tcp_data_offset = (data[offset + 12] >> 4) & 0x0f;
        const tcp_header_len = tcp_data_offset * 4;
        parsed.tcp_flags = data[offset + 13];

        if (len < offset + tcp_header_len) return null;

        parsed.has_tcp = true;
        offset += tcp_header_len;
      } else if (parsed.protocol === Protocol.UDP) {
        if (len < offset + 8) return null;

        parsed.src_port = data.readUInt16BE(offset);
        parsed.dest_port = data.readUInt16BE(offset + 2);

        parsed.has_udp = true;
        offset += 8;
      }
    }

    // Set Payload
    if (offset < len) {
      parsed.payload_length = len - offset;
      parsed.payload_data = data.slice(offset);
      parsed.payload_offset = offset; // Keep track of where payload starts in original data
    }

    return parsed;
  }

  static macToString(macBuffer) {
    return Array.from(macBuffer)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join(":");
  }

  /**
   * Converts a 32-bit UINT (LE) to an IP string.
   * Match the C++ ipToString implementation logic:
   * ss << ((ip >> 0) & 0xFF) << "." << ((ip >> 8) & 0xFF) ...
   */
  static ipToString(ipInt) {
    return [
      (ipInt >> 0) & 0xff,
      (ipInt >> 8) & 0xff,
      (ipInt >> 16) & 0xff,
      (ipInt >> 24) & 0xff,
    ].join(".");
  }

  static protocolToString(protocol) {
    switch (protocol) {
      case Protocol.ICMP:
        return "ICMP";
      case Protocol.TCP:
        return "TCP";
      case Protocol.UDP:
        return "UDP";
      default:
        return `Unknown(${protocol})`;
    }
  }

  static tcpFlagsToString(flags) {
    const result = [];
    if (flags & TCPFlags.SYN) result.push("SYN");
    if (flags & TCPFlags.ACK) result.push("ACK");
    if (flags & TCPFlags.FIN) result.push("FIN");
    if (flags & TCPFlags.RST) result.push("RST");
    if (flags & TCPFlags.PSH) result.push("PSH");
    if (flags & TCPFlags.URG) result.push("URG");
    return result.length > 0 ? result.join(" ") : "none";
  }
}

module.exports = PacketParser;
