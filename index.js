/**
 * @file index.js
 * @description Main entry point for the JavaScript Packet Analyzer.
 */

const DPIEngine = require("./src/dpi_engine");
const path = require("path");

async function main() {
  console.log("====================================");
  console.log("     Packet Analyzer JS v1.0");
  console.log("====================================\n");

  const args = process.argv.slice(2);
  if (args.length < 1) {
    console.log("Usage: node index.js <pcap_file> [output_pcap] [rules_file]");
    console.log("\nArguments:");
    console.log("  pcap_file   - Path to input .pcap file");
    console.log(
      "  output_pcap - (Optional) Path to save filtered packets (default: output_js.pcap)",
    );
    console.log("  rules_file  - (Optional) Path to rules configuration file");
    process.exit(1);
  }

  const inputFile = args[0];
  const outputFile = args[1] || "output_js.pcap";
  const rulesFile = args[2] || "";

  const engine = new DPIEngine({
    rules_file: rulesFile,
    verbose: true,
  });

  try {
    const success = await engine.processFile(inputFile, outputFile);
    if (!success) {
      console.error("Failed to process file.");
      process.exit(1);
    }
  } catch (err) {
    console.error("Critical error during processing:", err);
    process.exit(1);
  }
}

main();
