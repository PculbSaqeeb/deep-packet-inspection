/**
 * @file sni_extractor.js
 * @description classes to extract domain/SNI from various protocols.
 */

class SNIExtractor {
  static readUint16BE(data, offset) {
    return data.readUInt16BE(offset);
  }

  static readUint24BE(data, offset) {
    return (data[offset] << 16) | (data[offset + 1] << 8) | data[offset + 2];
  }

  static isTLSClientHello(payload) {
    if (payload.length < 9) return false;

    // Content Type: Handshake (0x16)
    if (payload[0] !== 0x16) return false;

    // Version: 0x0300 - 0x0304
    const version = payload.readUInt16BE(1);
    if (version < 0x0300 || version > 0x0304) return false;

    // Record length
    const recordLength = payload.readUInt16BE(3);
    if (recordLength > payload.length - 5) return false;

    // Handshake type: Client Hello (0x01)
    if (payload[5] !== 0x01) return false;

    return true;
  }

  static extract(payload) {
    if (!this.isTLSClientHello(payload)) return null;

    try {
      let offset = 5; // Skip TLS record header

      // Handshake header
      // const handshakeType = payload[offset];
      // const handshakeLength = this.readUint24BE(payload, offset + 1);
      offset += 4;

      // Client Hello body
      // Version (2), Random (32)
      offset += 34;

      // Session ID
      if (offset >= payload.length) return null;
      const sessionIdLength = payload[offset];
      offset += 1 + sessionIdLength;

      // Cipher suites
      if (offset + 2 > payload.length) return null;
      const cipherSuitesLength = payload.readUInt16BE(offset);
      offset += 2 + cipherSuitesLength;

      // Compression methods
      if (offset >= payload.length) return null;
      const compressionMethodsLength = payload[offset];
      offset += 1 + compressionMethodsLength;

      // Extensions
      if (offset + 2 > payload.length) return null;
      const extensionsLength = payload.readUInt16BE(offset);
      offset += 2;

      const extensionsEnd = Math.min(offset + extensionsLength, payload.length);

      while (offset + 4 <= extensionsEnd) {
        const extType = payload.readUInt16BE(offset);
        const extLen = payload.readUInt16BE(offset + 2);
        offset += 4;

        if (offset + extLen > extensionsEnd) break;

        if (extType === 0x0000) {
          // Server Name Indication
          if (extLen < 5) break;
          // const listLen = payload.readUInt16BE(offset);
          const sniType = payload[offset + 2];
          const sniLen = payload.readUInt16BE(offset + 3);

          if (sniType === 0x00 && offset + 5 + sniLen <= payload.length) {
            return payload.toString("utf8", offset + 5, offset + 5 + sniLen);
          }
        }
        offset += extLen;
      }
    } catch (e) {
      // Parsing errors
    }

    return null;
  }
}

class HTTPHostExtractor {
  static isHTTPRequest(payload) {
    if (payload.length < 4) return false;
    const methods = ["GET ", "POST", "PUT ", "HEAD", "DELE", "PATC", "OPTI"];
    const prefix = payload.toString("utf8", 0, 4);
    return methods.includes(prefix);
  }

  static extract(payload) {
    if (!this.isHTTPRequest(payload)) return null;

    const content = payload.toString("utf8");
    const lines = content.split(/\r?\n/);
    for (const line of lines) {
      if (line.toLowerCase().startsWith("host:")) {
        let host = line.substring(5).trim();
        const colonIndex = host.indexOf(":");
        if (colonIndex !== -1) {
          host = host.substring(0, colonIndex);
        }
        return host;
      }
    }
    return null;
  }
}

class DNSExtractor {
  static isDNSQuery(payload) {
    if (payload.length < 12) return false;
    const flags = payload[2];
    if (flags & 0x80) return false; // Response

    const qdcount = payload.readUInt16BE(4);
    return qdcount > 0;
  }

  static extractQuery(payload) {
    if (!this.isDNSQuery(payload)) return null;

    try {
      let offset = 12;
      const labels = [];
      while (offset < payload.length) {
        const len = payload[offset];
        if (len === 0) break;
        if (len > 63) break; // Compression/Invalid

        offset++;
        if (offset + len > payload.length) break;
        labels.push(payload.toString("utf8", offset, offset + len));
        offset += len;
      }
      return labels.length > 0 ? labels.join(".") : null;
    } catch (e) {
      return null;
    }
  }
}

class QUICSNIExtractor {
  static isQUICInitial(payload) {
    if (payload.length < 5) return false;
    return (payload[0] & 0x80) !== 0; // Long header
  }

  static extract(payload) {
    if (!this.isQUICInitial(payload)) return null;

    // Simplified: Search for Handshake Type (0x01) then SNI extension
    for (let i = 0; i < payload.length - 50; i++) {
      if (payload[i] === 0x01) {
        // Potential Client Hello start?
        // SNIExtractor.extract expects record header, but here it's naked handshake
        // We'll skip some bytes and try to find SNI pattern
        const sni = SNIExtractor.extract(payload.slice(i - 5));
        if (sni) return sni;
      }
    }
    return null;
  }
}

module.exports = {
  SNIExtractor,
  HTTPHostExtractor,
  DNSExtractor,
  QUICSNIExtractor,
};
