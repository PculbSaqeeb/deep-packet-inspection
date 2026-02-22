/**
 * @file rule_manager.js
 * @description Class to manage firewall and DPI filtering rules.
 */

const fs = require("fs");
const { appTypeToString, AppType } = require("./types");

class RuleManager {
  constructor() {
    this.blockedIPs = new Set();
    this.blockedApps = new Set();
    this.blockedDomains = new Set();
    this.domainPatterns = [];
    this.blockedPorts = new Set();
  }

  /**
   * Converts IP string to 32-bit UINT (LE).
   * Match C++ logic: result |= (octet << shift);
   */
  static parseIP(ip) {
    const octets = ip.split(".");
    if (octets.length !== 4) return 0;
    let result = 0;
    let shift = 0;
    for (const octet of octets) {
      result |= parseInt(octet, 10) << shift;
      shift += 8;
    }
    return result >>> 0; // Ensure unsigned
  }

  static ipToString(ip) {
    return [
      (ip >> 0) & 0xff,
      (ip >> 8) & 0xff,
      (ip >> 16) & 0xff,
      (ip >> 24) & 0xff,
    ].join(".");
  }

  blockIP(ip) {
    const ipUint = typeof ip === "string" ? RuleManager.parseIP(ip) : ip;
    this.blockedIPs.add(ipUint >>> 0);
    console.log(`[RuleManager] Blocked IP: ${RuleManager.ipToString(ipUint)}`);
  }

  unblockIP(ip) {
    const ipUint = typeof ip === "string" ? RuleManager.parseIP(ip) : ip;
    this.blockedIPs.delete(ipUint >>> 0);
    console.log(
      `[RuleManager] Unblocked IP: ${RuleManager.ipToString(ipUint)}`,
    );
  }

  isIPBlocked(ip) {
    return this.blockedIPs.has(ip >>> 0);
  }

  blockApp(app) {
    this.blockedApps.add(app);
    console.log(`[RuleManager] Blocked app: ${appTypeToString(app)}`);
  }

  unblockApp(app) {
    this.blockedApps.delete(app);
    console.log(`[RuleManager] Unblocked app: ${appTypeToString(app)}`);
  }

  isAppBlocked(app) {
    return this.blockedApps.has(app);
  }

  blockDomain(domain) {
    if (domain.includes("*")) {
      this.domainPatterns.push(domain.toLowerCase());
    } else {
      this.blockedDomains.add(domain.toLowerCase());
    }
    console.log(`[RuleManager] Blocked domain: ${domain}`);
  }

  unblockDomain(domain) {
    const lowerDomain = domain.toLowerCase();
    if (domain.includes("*")) {
      this.domainPatterns = this.domainPatterns.filter(
        (p) => p !== lowerDomain,
      );
    } else {
      this.blockedDomains.delete(lowerDomain);
    }
    console.log(`[RuleManager] Unblocked domain: ${domain}`);
  }

  isDomainBlocked(domain) {
    if (!domain) return false;
    const lowerDomain = domain.toLowerCase();

    if (this.blockedDomains.has(lowerDomain)) return true;

    for (const pattern of this.domainPatterns) {
      if (this.domainMatchesPattern(lowerDomain, pattern)) return true;
    }
    return false;
  }

  domainMatchesPattern(domain, pattern) {
    if (pattern.startsWith("*.")) {
      const suffix = pattern.substring(1); // .example.com
      if (domain.endsWith(suffix)) return true;
      if (domain === pattern.substring(2)) return true; // example.com matches *.example.com
    }
    return false;
  }

  blockPort(port) {
    this.blockedPorts.add(port);
    console.log(`[RuleManager] Blocked port: ${port}`);
  }

  unblockPort(port) {
    this.blockedPorts.delete(port);
  }

  isPortBlocked(port) {
    return this.blockedPorts.has(port);
  }

  /**
   * @returns {object|null} Block reason or null
   */
  shouldBlock(srcIp, dstPort, app, domain) {
    if (this.isIPBlocked(srcIp))
      return { type: "IP", detail: RuleManager.ipToString(srcIp) };
    if (this.isPortBlocked(dstPort))
      return { type: "PORT", detail: dstPort.toString() };
    if (this.isAppBlocked(app))
      return { type: "APP", detail: appTypeToString(app) };
    if (domain && this.isDomainBlocked(domain))
      return { type: "DOMAIN", detail: domain };
    return null;
  }

  saveRules(filename) {
    let content = "[BLOCKED_IPS]\n";
    for (const ip of this.blockedIPs)
      content += RuleManager.ipToString(ip) + "\n";

    content += "\n[BLOCKED_APPS]\n";
    for (const app of this.blockedApps) content += appTypeToString(app) + "\n";

    content += "\n[BLOCKED_DOMAINS]\n";
    for (const domain of this.blockedDomains) content += domain + "\n";
    for (const pattern of this.domainPatterns) content += pattern + "\n";

    content += "\n[BLOCKED_PORTS]\n";
    for (const port of this.blockedPorts) content += port + "\n";

    fs.writeFileSync(filename, content);
    console.log(`[RuleManager] Rules saved to: ${filename}`);
    return true;
  }

  loadRules(filename) {
    if (!fs.existsSync(filename)) return false;
    const content = fs.readFileSync(filename, "utf-8");
    const lines = content.split(/\r?\n/);
    let currentSection = "";

    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
        currentSection = trimmed;
        continue;
      }

      if (currentSection === "[BLOCKED_IPS]") {
        this.blockIP(trimmed);
      } else if (currentSection === "[BLOCKED_APPS]") {
        // Find AppType by string
        for (let i = 0; i < AppType.APP_COUNT; i++) {
          if (appTypeToString(i) === trimmed) {
            this.blockApp(i);
            break;
          }
        }
      } else if (currentSection === "[BLOCKED_DOMAINS]") {
        this.blockDomain(trimmed);
      } else if (currentSection === "[BLOCKED_PORTS]") {
        this.blockPort(parseInt(trimmed, 10));
      }
    }
    console.log(`[RuleManager] Rules loaded from: ${filename}`);
    return true;
  }

  getStats() {
    return {
      blocked_ips: this.blockedIPs.size,
      blocked_apps: this.blockedApps.size,
      blocked_domains: this.blockedDomains.size + this.domainPatterns.length,
      blocked_ports: this.blockedPorts.size,
    };
  }
}

module.exports = RuleManager;
