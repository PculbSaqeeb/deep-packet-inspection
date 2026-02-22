/**
 * @file pcap_reader.js
 * @description Class to read and parse PCAP files.
 */

const fs = require("fs");

class PcapReader {
  constructor() {
    this.fileDescriptor = null;
    this.globalHeader = null;
    this.needsByteSwap = false;
    this.isOpened = false;
  }

  /**
   * Open a PCAP file for reading.
   * @param {string} filename
   * @returns {boolean}
   */
  open(filename) {
    this.close();

    try {
      this.fileDescriptor = fs.openSync(filename, "r");
      this.isOpened = true;
    } catch (err) {
      console.error(`Error: Could not open file: ${filename}`, err);
      return false;
    }

    // Read global header (24 bytes)
    const headerBuffer = Buffer.alloc(24);
    const bytesRead = fs.readSync(
      this.fileDescriptor,
      headerBuffer,
      0,
      24,
      null,
    );

    if (bytesRead !== 24) {
      console.error("Error: Could not read PCAP global header");
      this.close();
      return false;
    }

    const magic = headerBuffer.readUInt32LE(0);
    if (magic === 0xa1b2c3d4) {
      this.needsByteSwap = false;
      this.globalHeader = {
        magicNumber: magic,
        versionMajor: headerBuffer.readUInt16LE(4),
        versionMinor: headerBuffer.readUInt16LE(6),
        thiszone: headerBuffer.readInt32LE(8),
        sigfigs: headerBuffer.readUInt32LE(12),
        snaplen: headerBuffer.readUInt32LE(16),
        network: headerBuffer.readUInt32LE(20),
      };
    } else if (magic === 0xd4c3b2a1) {
      this.needsByteSwap = true;
      this.globalHeader = {
        magicNumber: magic,
        versionMajor: headerBuffer.readUInt16BE(4), // Swapped
        versionMinor: headerBuffer.readUInt16BE(6), // Swapped
        thiszone: headerBuffer.readInt32BE(8), // Swapped
        sigfigs: headerBuffer.readUInt32BE(12), // Swapped
        snaplen: headerBuffer.readUInt32BE(16), // Swapped
        network: headerBuffer.readUInt32BE(20), // Swapped
      };
    } else {
      console.error(
        `Error: Invalid PCAP magic number: 0x${magic.toString(16)}`,
      );
      this.close();
      return false;
    }

    console.log(`Opened PCAP file: ${filename}`);
    console.log(
      `  Version: ${this.globalHeader.versionMajor}.${this.globalHeader.versionMinor}`,
    );
    console.log(`  Snaplen: ${this.globalHeader.snaplen} bytes`);
    console.log(
      `  Link type: ${this.globalHeader.network}${this.globalHeader.network === 1 ? " (Ethernet)" : ""}`,
    );

    return true;
  }

  /**
   * Close the file.
   */
  close() {
    if (this.isOpened) {
      fs.closeSync(this.fileDescriptor);
      this.isOpened = false;
    }
    this.fileDescriptor = null;
    this.globalHeader = null;
    this.needsByteSwap = false;
  }

  /**
   * Read the next packet from the file.
   * @returns {object|null} Raw packet object or null if EOF/error.
   */
  readNextPacket() {
    if (!this.isOpened) return null;

    const headerBuffer = Buffer.alloc(16);
    let bytesRead;
    try {
      bytesRead = fs.readSync(this.fileDescriptor, headerBuffer, 0, 16, null);
    } catch (err) {
      return null;
    }

    if (bytesRead !== 16) return null;

    let packetHeader;
    if (!this.needsByteSwap) {
      packetHeader = {
        ts_sec: headerBuffer.readUInt32LE(0),
        ts_usec: headerBuffer.readUInt32LE(4),
        incl_len: headerBuffer.readUInt32LE(8),
        orig_len: headerBuffer.readUInt32LE(12),
      };
    } else {
      packetHeader = {
        ts_sec: headerBuffer.readUInt32BE(0),
        ts_usec: headerBuffer.readUInt32BE(4),
        incl_len: headerBuffer.readUInt32BE(8),
        orig_len: headerBuffer.readUInt32BE(12),
      };
    }

    // Sanity check
    if (
      packetHeader.incl_len > this.globalHeader.snaplen ||
      packetHeader.incl_len > 65535
    ) {
      console.error(`Error: Invalid packet length: ${packetHeader.incl_len}`);
      return null;
    }

    const dataBuffer = Buffer.alloc(packetHeader.incl_len);
    try {
      bytesRead = fs.readSync(
        this.fileDescriptor,
        dataBuffer,
        0,
        packetHeader.incl_len,
        null,
      );
    } catch (err) {
      console.error("Error: Could not read packet data", err);
      return null;
    }

    if (bytesRead !== packetHeader.incl_len) {
      console.error("Error: Could not read full packet data");
      return null;
    }

    return {
      header: packetHeader,
      data: dataBuffer,
    };
  }

  getGlobalHeader() {
    return this.globalHeader;
  }

  isOpen() {
    return this.isOpened;
  }
}

module.exports = PcapReader;
