#!/usr/bin/env node
/*
 * validate_kql.js - check every KQL file with Microsoft's own Kusto parser and analyzer.
 *
 * Uses Kusto.Language (the engine behind the Sentinel / Defender / Data Explorer query
 * editors), in the JavaScript build Microsoft publishes on npm as
 * @kusto/language-service-next. Each query is parsed AND semantically analyzed against the
 * table schemas below, which catches:
 *   - syntax errors
 *   - unknown operators and functions
 *   - misspelled or missing column names
 *   - type mismatches
 * It doesn't tell you whether the data exists in your workspace.
 *
 * One-time setup (from the repo root):
 *     npm install --no-save @kusto/language-service-next@12.4.1
 * Run:
 *     node scripts/validate_kql.js            exit 0 = all good
 *     node scripts/validate_kql.js --self-test   also proves the checker catches errors
 */
const fs = require("fs");
const path = require("path");

global.Bridge = require("@kusto/language-service-next/bridge.js");
require("@kusto/language-service-next/Kusto.Language.Bridge.js");
const K = global.Kusto.Language;

// ---- Table schemas: columns the queries touch plus common neighbours, from the Sentinel
//      and Defender XDR schema references. Add a column here if a new query needs it.
const schemas = {
  CommonSecurityLog: "(TimeGenerated:datetime, DeviceVendor:string, DeviceProduct:string, DeviceVersion:string, " +
    "DeviceEventClassID:string, Activity:string, LogSeverity:string, Message:string, SourceIP:string, SourcePort:int, " +
    "DestinationIP:string, DestinationPort:int, SourceUserName:string, DestinationUserName:string, DeviceAction:string, " +
    "Protocol:string, Computer:string, DeviceName:string, DeviceAddress:string, DeviceInboundInterface:string, " +
    "DeviceOutboundInterface:string, RequestURL:string, AdditionalExtensions:string)",
  Syslog: "(TimeGenerated:datetime, Computer:string, HostName:string, HostIP:string, Facility:string, " +
    "SeverityLevel:string, SyslogMessage:string, ProcessName:string, ProcessID:int)",
  DeviceNetworkEvents: "(Timestamp:datetime, DeviceId:string, DeviceName:string, ActionType:string, RemoteIP:string, " +
    "RemotePort:int, RemoteUrl:string, LocalIP:string, LocalPort:int, Protocol:string, InitiatingProcessFileName:string, " +
    "InitiatingProcessCommandLine:string, ReportId:long)",
  DeviceInfo: "(Timestamp:datetime, DeviceId:string, DeviceName:string, DeviceType:string, DeviceCategory:string, " +
    "OSPlatform:string, OSVersion:string, Vendor:string, Model:string, PublicIP:string, ReportId:long)",
  DeviceTvmSoftwareVulnerabilities: "(DeviceId:string, DeviceName:string, OSPlatform:string, OSVersion:string, " +
    "SoftwareVendor:string, SoftwareName:string, SoftwareVersion:string, CveId:string, VulnerabilitySeverityLevel:string, " +
    "RecommendedSecurityUpdate:string, RecommendedSecurityUpdateId:string)",
};
const tables = Object.entries(schemas).map(([n, s]) => new K.Symbols.TableSymbol.$ctor7(n, s, null));
const db = new K.Symbols.DatabaseSymbol.$ctor1("SecurityDb", tables);
const globals = K.GlobalState.Default.WithDatabase(db);

function errorsFor(text) {
  const code = K.KustoCode.ParseAndAnalyze(text, globals);
  const diags = code.GetDiagnostics();
  const out = [];
  for (let i = 0; i < diags.Count; i++) {
    const d = diags.getItem(i);
    if (d.Severity !== "Error") continue;
    const line = text.slice(0, d.Start).split("\n").length;
    out.push(`line ${line}: ${d.Message}  [${text.substr(d.Start, 40).replace(/\n/g, " ")}]`);
  }
  return out;
}

const dir = path.join(__dirname, "..", "queries", "kql");
let total = 0, bad = 0;
for (const f of fs.readdirSync(dir).filter((x) => x.endsWith(".kql")).sort()) {
  // The live query is every line that isn't a // comment.
  const text = fs.readFileSync(path.join(dir, f), "utf8").split("\n").filter((l) => !/^\s*\/\//.test(l)).join("\n");
  total++;
  const errs = errorsFor(text);
  if (errs.length === 0) { console.log(`OK    ${f}`); continue; }
  bad++;
  console.log(`FAIL  ${f}`);
  errs.forEach((e) => console.log(`        ${e}`));
}

if (process.argv.includes("--self-test")) {
  // Negative test: the checker must catch a misspelled column, a syntax error and a type mismatch.
  const planted = {
    "misspelled column": "CommonSecurityLog | where DeviceEventClasID == '199005'",
    "syntax error": "CommonSecurityLog | where (DeviceEventClassID == '199005'",
    "type mismatch": "CommonSecurityLog | where SourcePort has_cidr 5",
  };
  for (const [name, q] of Object.entries(planted)) {
    total++;
    const caught = errorsFor(q).length > 0;
    console.log(`${caught ? "OK  " : "MISS"}  self-test: ${name} ${caught ? "caught" : "NOT caught"}`);
    if (!caught) bad++;
  }
}
console.log(`\n${total} checks, ${bad} with errors`);
process.exit(bad ? 1 : 0);
