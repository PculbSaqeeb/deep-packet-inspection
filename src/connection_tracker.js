/**
 * @file connection_tracker.js
 * @description Class to track and manage network flows.
 */

const {
  ConnectionState,
  PacketAction,
  AppType,
  appTypeToString,
} = require("./types");

class ConnectionTracker {
  constructor(fpId, maxConnections = 100000) {
    this.fpId = fpId;
    this.maxConnections = maxConnections;
    this.connections = new Map();

    // Stats
    this.totalSeen = 0;
    this.classifiedCount = 0;
    this.blockedCount = 0;
  }

  /**
   * @param {object} tuple - { src_ip, dst_ip, src_port, dst_port, protocol }
   * @returns {string} Hash key
   */
  static getTupleKey(tuple) {
    return `${tuple.src_ip}:${tuple.src_port}->${tuple.dst_ip}:${tuple.dst_port}|${tuple.protocol}`;
  }

  static getReverseTupleKey(tuple) {
    return `${tuple.dst_ip}:${tuple.dst_port}->${tuple.src_ip}:${tuple.src_port}|${tuple.protocol}`;
  }

  getOrCreateConnection(tuple) {
    const key = ConnectionTracker.getTupleKey(tuple);
    if (this.connections.has(key)) {
      return this.connections.get(key);
    }

    // Try reverse key for bidirectional tracking
    const revKey = ConnectionTracker.getReverseTupleKey(tuple);
    if (this.connections.has(revKey)) {
      return this.connections.get(revKey);
    }

    if (this.connections.size >= this.maxConnections) {
      this.evictOldest();
    }

    const conn = {
      tuple,
      state: ConnectionState.NEW,
      app_type: AppType.UNKNOWN,
      sni: "",
      packets_in: 0,
      packets_out: 0,
      bytes_in: 0,
      bytes_out: 0,
      first_seen: Date.now(),
      last_seen: Date.now(),
      action: PacketAction.FORWARD,
      syn_seen: false,
      syn_ack_seen: false,
      fin_seen: false,
    };

    this.connections.set(key, conn);
    this.totalSeen++;
    return conn;
  }

  getConnection(tuple) {
    const key = ConnectionTracker.getTupleKey(tuple);
    let conn = this.connections.get(key);
    if (!conn) {
      conn = this.connections.get(ConnectionTracker.getReverseTupleKey(tuple));
    }
    return conn;
  }

  updateConnection(conn, packetSize, isOutbound) {
    if (!conn) return;
    conn.last_seen = Date.now();
    if (isOutbound) {
      conn.packets_out++;
      conn.bytes_out += packetSize;
    } else {
      conn.packets_in++;
      conn.bytes_in += packetSize;
    }
  }

  classifyConnection(conn, app, sni) {
    if (!conn) return;
    if (conn.state !== ConnectionState.CLASSIFIED) {
      conn.app_type = app;
      conn.sni = sni || "";
      conn.state = ConnectionState.CLASSIFIED;
      this.classifiedCount++;
    }
  }

  blockConnection(conn) {
    if (!conn) return;
    conn.state = ConnectionState.BLOCKED;
    conn.action = PacketAction.DROP;
    this.blockedCount++;
  }

  evictOldest() {
    if (this.connections.size === 0) return;
    let oldestKey = null;
    let oldestTime = Infinity;

    for (const [key, conn] of this.connections.entries()) {
      if (conn.last_seen < oldestTime) {
        oldestTime = conn.last_seen;
        oldestKey = key;
      }
    }

    if (oldestKey) this.connections.delete(oldestKey);
  }

  getStats() {
    return {
      active_connections: this.connections.size,
      total_connections_seen: this.totalSeen,
      classified_connections: this.classifiedCount,
      blocked_connections: this.blockedCount,
    };
  }
}

class GlobalConnectionTable {
  constructor(numFps) {
    this.trackers = new Array(numFps).fill(null);
  }

  registerTracker(fpId, tracker) {
    if (fpId < this.trackers.length) {
      this.trackers[fpId] = tracker;
    }
  }

  getGlobalStats() {
    let totalActive = 0;
    let totalSeen = 0;
    const appDistribution = {};
    const domainCounts = {};

    for (const tracker of this.trackers) {
      if (!tracker) continue;
      const stats = tracker.getStats();
      totalActive += stats.active_connections;
      totalSeen += stats.total_connections_seen;

      for (const conn of tracker.connections.values()) {
        appDistribution[conn.app_type] =
          (appDistribution[conn.app_type] || 0) + 1;
        if (conn.sni) {
          domainCounts[conn.sni] = (domainCounts[conn.sni] || 0) + 1;
        }
      }
    }

    const topDomains = Object.entries(domainCounts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 20);

    return {
      total_active_connections: totalActive,
      total_connections_seen: totalSeen,
      app_distribution: appDistribution,
      top_domains: topDomains,
    };
  }

  generateReport() {
    const stats = this.getGlobalStats();
    let report =
      "\n╔══════════════════════════════════════════════════════════════╗\n";
    report +=
      "║               CONNECTION STATISTICS REPORT                    ║\n";
    report +=
      "╠══════════════════════════════════════════════════════════════╣\n";
    report += `║ Active Connections:     ${stats.total_active_connections.toString().padStart(10)}                          ║\n`;
    report += `║ Total Connections Seen: ${stats.total_connections_seen.toString().padStart(10)}                          ║\n`;
    report +=
      "╠══════════════════════════════════════════════════════════════╣\n";
    report +=
      "║                    APPLICATION BREAKDOWN                      ║\n";
    report +=
      "╠══════════════════════════════════════════════════════════════╣\n";

    let totalApps = Object.values(stats.app_distribution).reduce(
      (a, b) => a + b,
      0,
    );
    const sortedApps = Object.entries(stats.app_distribution).sort(
      (a, b) => b[1] - a[1],
    );

    for (const [appType, count] of sortedApps) {
      const pct =
        totalApps > 0 ? ((100.0 * count) / totalApps).toFixed(1) : "0.0";
      const appName = appTypeToString(parseInt(appType, 10));
      report += `║ ${appName.padEnd(20)} ${count.toString().padStart(10)} (${pct.padStart(5)}%)           ║\n`;
    }

    if (stats.top_domains.length > 0) {
      report +=
        "╠══════════════════════════════════════════════════════════════╣\n";
      report +=
        "║                      TOP DOMAINS                             ║\n";
      report +=
        "╠══════════════════════════════════════════════════════════════╣\n";
      for (const [domain, count] of stats.top_domains) {
        let d = domain;
        if (d.length > 35) d = d.substring(0, 32) + "...";
        report += `║ ${d.padEnd(40)} ${count.toString().padStart(10)}           ║\n`;
      }
    }

    report +=
      "╚══════════════════════════════════════════════════════════════╝\n";
    return report;
  }
}

module.exports = { ConnectionTracker, GlobalConnectionTable };
