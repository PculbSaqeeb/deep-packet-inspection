/**
 * @file dpi_engine.js
 * @description Main orchestrator for the Deep Packet Inspection system.
 */

const fs = require("fs");
const PcapReader = require("./pcap_reader");
const PacketParser = require("./packet_parser");
const RuleManager = require("./rule_manager");
const {
  ConnectionTracker,
  GlobalConnectionTable,
} = require("./connection_tracker");
const {
  SNIExtractor,
  HTTPHostExtractor,
  DNSExtractor,
  QUICSNIExtractor,
} = require("./sni_extractor");
const {
  AppType,
  sniToAppType,
  PacketAction,
  Protocol,
  ConnectionState,
} = require("./types");

class DPIEngine {
  constructor(config = {}) {
    this.config = Object.assign(
      {
        num_load_balancers: 1, // Simplified for Node-JS version
        fps_per_lb: 1,
        rules_file: "",
        verbose: false,
      },
      config,
    );

    this.ruleManager = new RuleManager();
    this.connectionTracker = new ConnectionTracker(0); // 1 instance for JS
    this.globalConnTable = new GlobalConnectionTable(1);
    this.globalConnTable.registerTracker(0, this.connectionTracker);

    this.stats = {
      total_packets: 0,
      total_bytes: 0,
      forwarded_packets: 0,
      dropped_packets: 0,
      tcp_packets: 0,
      udp_packets: 0,
    };

    this.outputFile = null;
  }

  async processFile(inputFile, outputFile) {
    console.log(`\n[DPIEngine] Processing: ${inputFile}`);
    console.log(`[DPIEngine] Output to:  ${outputFile}\n`);

    if (this.config.rules_file) {
      this.ruleManager.loadRules(this.config.rules_file);
    }

    const reader = new PcapReader();
    if (!reader.open(inputFile)) return false;

    // Open output file
    try {
      this.outputFile = fs.openSync(outputFile, "w");
      this.writeOutputHeader(reader.getGlobalHeader());
    } catch (err) {
      console.error("[DPIEngine] Error: Cannot open output file", err);
      return false;
    }

    console.log("[DPIEngine] Starting packet processing...");

    let raw;
    while ((raw = reader.readNextPacket())) {
      this.stats.total_packets++;
      this.stats.total_bytes += raw.data.length;

      const parsed = PacketParser.parse(raw);
      if (!parsed) continue;

      if (parsed.protocol === Protocol.TCP) this.stats.tcp_packets++;
      else if (parsed.protocol === Protocol.UDP) this.stats.udp_packets++;

      // DPI Logic
      const action = this.inspectPacket(parsed);

      if (action === PacketAction.DROP) {
        this.stats.dropped_packets++;
      } else {
        this.stats.forwarded_packets++;
        this.writeOutputPacket(raw);
      }
    }

    console.log("[DPIEngine] Finished processing.");
    fs.closeSync(this.outputFile);
    reader.close();

    console.log(this.generateReport());
    console.log(this.globalConnTable.generateReport());

    return true;
  }

  inspectPacket(parsed) {
    if (!parsed.has_ip) return PacketAction.FORWARD;

    const tuple = {
      src_ip: RuleManager.parseIP(parsed.src_ip),
      dst_ip: RuleManager.parseIP(parsed.dest_ip),
      src_port: parsed.src_port,
      dst_port: parsed.dest_port,
      protocol: parsed.protocol,
    };

    const conn = this.connectionTracker.getOrCreateConnection(tuple);
    this.connectionTracker.updateConnection(
      conn,
      parsed.payload_length || 0,
      true,
    );

    // 1. Check if already blocked
    if (conn.state === ConnectionState.BLOCKED) return PacketAction.DROP;

    // 2. Check Rule Manager (Core Rules)
    const blockReason = this.ruleManager.shouldBlock(
      tuple.src_ip,
      tuple.dst_port,
      conn.app_type,
      conn.sni,
    );
    if (blockReason) {
      this.connectionTracker.blockConnection(conn);
      if (this.config.verbose) {
        console.log(
          `[DPIEngine] BLOCKED flow: ${conn.sni || parsed.dest_ip} reason: ${blockReason.type} (${blockReason.detail})`,
        );
      }
      return PacketAction.DROP;
    }

    // 3. Application Classification (if not yet classified)
    if (conn.state !== ConnectionState.CLASSIFIED && parsed.payload_data) {
      let sni = null;
      let appType = AppType.UNKNOWN;

      if (parsed.has_tcp && parsed.dest_port === 443) {
        sni = SNIExtractor.extract(parsed.payload_data);
        if (sni) appType = sniToAppType(sni);
      } else if (parsed.has_tcp && parsed.dest_port === 80) {
        sni = HTTPHostExtractor.extract(parsed.payload_data);
        if (sni) appType = AppType.HTTP;
      } else if (
        parsed.has_udp &&
        (parsed.dest_port === 53 || parsed.src_port === 53)
      ) {
        sni = DNSExtractor.extractQuery(parsed.payload_data);
        if (sni) appType = AppType.DNS;
      } else if (parsed.has_udp && parsed.dest_port === 443) {
        sni = QUICSNIExtractor.extract(parsed.payload_data);
        if (sni) appType = AppType.QUIC;
      }

      if (sni || appType !== AppType.UNKNOWN) {
        this.connectionTracker.classifyConnection(conn, appType, sni);
        // Re-check rules after classification
        const postClassifyBlock = this.ruleManager.shouldBlock(
          tuple.src_ip,
          tuple.dst_port,
          conn.app_type,
          conn.sni,
        );
        if (postClassifyBlock) {
          this.connectionTracker.blockConnection(conn);
          return PacketAction.DROP;
        }
      }
    }

    return PacketAction.FORWARD;
  }

  writeOutputHeader(header) {
    const buffer = Buffer.alloc(24);
    buffer.writeUInt32LE(header.magicNumber, 0);
    buffer.writeUInt16LE(header.versionMajor, 4);
    buffer.writeUInt16LE(header.versionMinor, 6);
    buffer.writeInt32LE(header.thiszone, 8);
    buffer.writeUInt32LE(header.sigfigs, 12);
    buffer.writeUInt32LE(header.snaplen, 16);
    buffer.writeUInt32LE(header.network, 20);
    fs.writeSync(this.outputFile, buffer);
  }

  writeOutputPacket(raw) {
    const header = Buffer.alloc(16);
    header.writeUInt32LE(raw.header.ts_sec, 0);
    header.writeUInt32LE(raw.header.ts_usec, 4);
    header.writeUInt32LE(raw.header.incl_len, 8);
    header.writeUInt32LE(raw.header.orig_len, 12);
    fs.writeSync(this.outputFile, header);
    fs.writeSync(this.outputFile, raw.data);
  }

  generateReport() {
    let report =
      "\n╔══════════════════════════════════════════════════════════════╗\n";
    report +=
      "║                    DPI ENGINE STATISTICS                      ║\n";
    report +=
      "╠══════════════════════════════════════════════════════════════╣\n";
    report += `║ Total Packets:      ${this.stats.total_packets.toString().padStart(12)}                          ║\n`;
    report += `║ Total Bytes:        ${this.stats.total_bytes.toString().padStart(12)}                          ║\n`;
    report += `║ TCP Packets:        ${this.stats.tcp_packets.toString().padStart(12)}                          ║\n`;
    report += `║ UDP Packets:        ${this.stats.udp_packets.toString().padStart(12)}                          ║\n`;
    report +=
      "╠══════════════════════════════════════════════════════════════╣\n";
    report += `║ Forwarded:          ${this.stats.forwarded_packets.toString().padStart(12)}                          ║\n`;
    report += `║ Dropped/Blocked:    ${this.stats.dropped_packets.toString().padStart(12)}                          ║\n`;
    if (this.stats.total_packets > 0) {
      const dropRate = (
        (100.0 * this.stats.dropped_packets) /
        this.stats.total_packets
      ).toFixed(2);
      report += `║ Drop Rate:          ${dropRate.padStart(11)}%                          ║\n`;
    }
    report +=
      "╚══════════════════════════════════════════════════════════════╝\n";
    return report;
  }
}

module.exports = DPIEngine;
