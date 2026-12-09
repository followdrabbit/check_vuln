"use strict";
const report = JSON.parse(document.getElementById("report-data").textContent);
const meta = report.metadata;
const totals = report.summary;
const deps = report.dependencies;
const vulnerabilities = deps.flatMap(dep => dep.vulnerabilities.map(vuln => ({
  ...vuln, dependency_id: dep.dependency_id, status: dep.status
})));
const panel = document.getElementById("panel");
const nav = document.getElementById("navigation");
const tabs = ["Overview", "Dependencies", "Vulnerabilities", "Remediation", "Data Sources", "Scan Errors", "Methodology"];
const severity = ["UNKNOWN", "NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
const priorities = ["P0", "P1", "P2", "P3", "UNASSESSED"];
const pageSize = 50;
const docs = {
  osv: "https://google.github.io/osv.dev/post-v1-querybatch/",
  github: "https://docs.github.com/en/rest/security-advisories/global-advisories",
  nvd: "https://nvd.nist.gov/developers/vulnerabilities",
  kev: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
  epss: "https://www.first.org/epss/api",
  pypi: "https://docs.pypi.org/api/json/"
};

function node(tag, text, style) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (style) element.className = style;
  return element;
}
function button(label, action) {
  const item = node("button", label);
  item.type = "button";
  item.addEventListener("click", action);
  return item;
}
function link(address, title = address) {
  try {
    const parsed = new URL(address);
    if (!["https:", "http:"].includes(parsed.protocol) || parsed.username || parsed.password) return node("span", title);
    const item = node("a", title);
    item.href = parsed.href;
    item.target = "_blank";
    item.rel = "noopener noreferrer";
    return item;
  } catch {
    return node("span", title);
  }
}
function percent(value) {
  return value == null ? "—" : new Intl.NumberFormat("en", {style:"percent", maximumFractionDigits:2}).format(value);
}
function showValue(value) {
  if (value == null || value === "") return "—";
  if (typeof value === "boolean") return value ? "Yes" : "No";
  if (typeof value === "object") return JSON.stringify(value, null, 2);
  return String(value);
}
function title(key) {
  return key.replaceAll("_", " ").replace(/^\w/, letter => letter.toUpperCase());
}
function details(row, references = []) {
  const dialog = node("dialog");
  dialog.setAttribute("aria-label", "Record details");
  dialog.append(button("Close details", () => dialog.close()), node("h2", "Record details"));
  for (const [key, value] of Object.entries(row)) {
    const group = node("details");
    group.append(node("summary", title(key)), node("pre", showValue(value)));
    if (["description", "remediation_reason", "errors", "evidence"].includes(key)) group.open = true;
    dialog.append(group);
  }
  if (references.length) {
    const list = node("ul");
    for (const ref of references) {
      const item = node("li");
      item.append(link(ref));
      list.append(item);
    }
    dialog.append(node("h3", "References"), list);
  }
  dialog.addEventListener("close", () => dialog.remove());
  document.body.append(dialog);
  dialog.showModal();
}
function aggregate(items, key) {
  const values = new Map();
  for (const item of items) {
    const label = key(item);
    values.set(label, (values.get(label) || 0) + 1);
  }
  return [...values.entries()];
}
function chart(name, entries, action) {
  const box = node("article");
  box.append(node("h3", name));
  const maximum = Math.max(1, ...entries.map(([, count]) => count));
  if (!entries.length) box.append(node("p", "No data", "muted"));
  for (const [label, count] of entries) {
    const bar = action ? button(undefined, () => action(label)) : node("div");
    bar.className = "chart-row";
    const meter = node("meter");
    meter.max = maximum;
    meter.value = count;
    meter.setAttribute("aria-label", label);
    bar.append(node("span", label), meter, node("span", count));
    box.append(bar);
  }
  return box;
}
function overview() {
  const cards = node("div", undefined, "cards");
  const total = totals.total_unique_package_versions;
  const ratio = total ? totals.total_vulnerable_package_versions / total : null;
  for (const [label, value] of [
    ["Unique packages", totals.total_unique_packages], ["Package versions", total],
    ["Vulnerable packages", totals.total_vulnerable_packages],
    ["No known vulnerabilities", totals.total_packages_without_known_vulnerabilities],
    ["Inconclusive versions", totals.total_inconclusive_packages],
    ["Unique vulnerabilities", totals.total_unique_vulnerabilities],
    ["Vulnerability occurrences", totals.total_vulnerability_occurrences],
    ["Critical occurrences", totals.severity_distribution.CRITICAL || 0],
    ["High occurrences", totals.severity_distribution.HIGH || 0],
    ["CISA KEV vulnerabilities", totals.total_kev_vulnerabilities],
    ["Vulnerable versions / " + total + " versions", percent(ratio)],
    ["Vulnerabilities with a reported fix", totals.total_vulnerabilities_with_fix]
  ]) {
    const card = node("div", undefined, "card");
    card.append(node("strong", typeof value === "number" ? value.toLocaleString("en") : value), node("span", label));
    cards.append(card);
  }
  const charts = node("div", undefined, "charts");
  const unique = new Map();
  for (const vuln of vulnerabilities) {
    const row = unique.get(vuln.vulnerability_id);
    if (!row || (vuln.epss_score ?? -1) > (row.epss_score ?? -1)) unique.set(vuln.vulnerability_id, vuln);
  }
  const byPackage = aggregate(vulnerabilities, item => item.package_name).sort((a,b) => b[1] - a[1]).slice(0,8);
  const epss = aggregate(unique.values(), item => item.epss_score == null ? "Unknown" :
    item.epss_score >= 0.1 ? "10% or higher" : "Below 10%");
  charts.append(
    chart("Occurrences by severity", Object.entries(totals.severity_distribution), label => openTab("Vulnerabilities", {severity:label})),
    chart("Occurrences by priority", Object.entries(totals.priority_distribution), label => openTab("Vulnerabilities", {priority:label})),
    chart("Dependency status", Object.entries(totals.status_distribution), label => openTab("Dependencies", {status:label})),
    chart("Packages by occurrence count", byPackage, label => openTab("Dependencies", {search:label})),
    chart("Fix availability", [["Reported fix", totals.total_vulnerabilities_with_fix], ["No known fix", totals.total_vulnerabilities_without_known_fix]]),
    chart("EPSS estimates", epss),
    chart("CISA KEV coverage", aggregate(unique.values(), v => v.cisa_kev == null ? "Unknown" : v.cisa_kev ? "Listed" : "Unlisted")),
    chart("Source availability", aggregate(report.source_status, s => s.status), () => openTab("Data Sources"))
  );
  if (meta.demonstration) panel.append(node("p", "Demonstration • simulated source responses", "notice"));
  if (meta.scan_status === "INCOMPLETE" || meta.sources_failed.length) {
    panel.append(node("p", "Partial coverage. Review Data Sources and Scan Errors.", "notice"));
  }
  panel.append(cards, charts);
}
function exportCSV(records, columns) {
  const escape = value => {
    let text = showValue(value);
    if (/^[\s\uFEFF]*[=+\-@]|\t|\r|\n/.test(text)) text = "'" + text;
    return '"' + text.replaceAll('"', '""') + '"';
  };
  const lines = [columns.map(([label]) => escape(label)).join(",")];
  for (const row of records) lines.push(columns.map(([, get]) => escape(get(row))).join(","));
  const address = URL.createObjectURL(new Blob(["\uFEFF" + lines.join("\r\n")], {type:"text/csv;charset=utf-8"}));
  const download = node("a");
  download.href = address;
  download.download = "filtered_results.csv";
  download.click();
  setTimeout(() => URL.revokeObjectURL(address), 500);
}
const packageOf = d => d.normalized_package_name || d.original_package_name;
const installed = d => d.normalized_version || d.original_version;
const key = name => row => row[name];
const depsColumns = [["Package",packageOf],["Installed version",installed],["Status",key("status")],
  ["Vulnerabilities",key("vulnerability_count")],
  ...severity.slice(2).reverse().concat("UNKNOWN").map(s => [title(s.toLowerCase()), d => d.vulnerabilities.filter(v => v.severity === s).length]),
  ["Highest CVSS",key("highest_cvss_score")],["Highest EPSS",d=>percent(d.highest_epss_score)],
  ["CISA KEV",key("kev_count")],["Priority",key("remediation_priority")],["Verified fix",key("recommended_fixed_version")]];
const vulnColumns = [["Vulnerability ID",key("vulnerability_id")],["Package",key("package_name")],
  ["Affected version",key("affected_version")],["Severity",key("severity")],["CVSS",key("cvss_score")],
  ["EPSS",v=>percent(v.epss_score)],["KEV",key("cisa_kev")],["CWE",v=>v.cwe_ids.join(", ")],
  ["Fixed versions",v=>v.fixed_versions.join(", ")],["Priority",key("remediation_priority")],["Source",v=>v.sources.join(", ")]];
const remediationColumns = [["Priority",key("remediation_priority")],["Package",packageOf],["Installed",installed],
  ["Verified candidate",key("recommended_fixed_version")],["Vulnerabilities",d=>d.vulnerabilities.map(v=>v.vulnerability_id).join(", ")],
  ["Highest severity",key("highest_severity")],["KEV occurrences",key("kev_count")],
  ["Recommendation",d=>d.vulnerabilities[0]?.remediation_recommendation],["Reason",d=>d.vulnerabilities[0]?.remediation_reason]];
function table(rows, columns, options = {}) {
  const {initial = {}, filters = {}, expand, initialSort} = options;
  const tools = node("div", undefined, "toolbar");
  const wrap = node("div", undefined, "table-box");
  const grid = node("table");
  const head = node("thead"), headers = node("tr"), body = node("tbody");
  const pager = node("div", undefined, "pager");
  const search = node("input");
  search.type = "search";
  search.placeholder = "Search results";
  search.value = initial.search || "";
  const inputs = {};
  const state = {page:0, sort:initialSort, direction:1};
  let filtered = rows;
  const label = (caption, input) => {
    const field = node("label", caption);
    field.append(input);
    tools.append(field);
  };
  label("Search", search);
  for (const [name, [caption, values, get]] of Object.entries(filters)) {
    const input = node("select");
    for (const value of ["", ...values]) {
      const option = node("option", value || "All");
      option.value = value;
      input.append(option);
    }
    input.value = initial[name] || "";
    inputs[name] = [input, get];
    label(caption, input);
    input.onchange = () => refresh(true);
  }
  tools.append(button("Clear filters", () => {
    search.value = "";
    for (const [input] of Object.values(inputs)) input.value = "";
    refresh(true);
  }), button("Export filtered CSV", () => exportCSV(filtered, columns)));
  search.title = "Search every displayed column";
  const status = node("span");
  status.setAttribute("aria-live", "polite");
  const previous = button("Previous", () => {state.page--; render();});
  const next = button("Next", () => {state.page++; render();});
  pager.append(previous, next, status);
  for (const [index, [name]] of columns.entries()) {
    const header = node("th");
    header.scope = "col";
    header.append(button(name, () => {
      state.direction = state.sort === index ? -state.direction : 1;
      state.sort = index;
      refresh(true);
    }));
    headers.append(header);
  }
  if (expand) headers.append(node("th", "Details"));
  head.append(headers);
  grid.append(head, body);
  wrap.append(grid);
  panel.append(tools, wrap, pager);
  const searchKeys = rows.map(row => columns.map(([, get]) => showValue(get(row))).join(" ").toLowerCase());
  const collator = new Intl.Collator("en", {numeric:true});
  function refresh(reset) {
    if (reset) state.page = 0;
    const query = search.value.trim().toLowerCase();
    filtered = rows.filter((row, index) => searchKeys[index].includes(query) &&
      Object.values(inputs).every(([input,get]) => !input.value || get(row) === input.value));
    for (const [i, header] of [...headers.children].entries()) {
      if (i === state.sort) header.setAttribute("aria-sort", state.direction === 1 ? "ascending" : "descending");
      else header.removeAttribute("aria-sort");
    }
    if (state.sort !== undefined) {
      const [name, get] = columns[state.sort];
      function sortable(row) {
        const value = get(row);
        if (name === "Severity" || name === "Highest severity") return severity.indexOf(value);
        if (name === "Priority") return priorities.indexOf(value);
        if (name.includes("EPSS")) return parseFloat(value) || 0;
        return value;
      }
      filtered.sort((a,b) => {
        const left = sortable(a), right = sortable(b);
        if (left == null || right == null) return (left == null) - (right == null);
        return state.direction * (typeof left === "number" && typeof right === "number" ?
          left - right : collator.compare(left, right));
      });
    }
    render();
  }
  function render() {
    body.replaceChildren();
    const chunk = filtered.slice(state.page * pageSize, (state.page + 1) * pageSize);
    for (const row of chunk) {
      const line = node("tr");
      for (const [, get] of columns) {
        const value = get(row);
        line.append(node("td", showValue(value), severity.includes(value) || value === row.status ? "pill " + value : undefined));
      }
      if (expand) {
        const cell = node("td");
        cell.append(button("View", () => expand(row)));
        line.append(cell);
      }
      body.append(line);
    }
    if (!chunk.length) {
      const cell = node("td", "No matching results", "muted");
      cell.colSpan = columns.length + Number(Boolean(expand));
      const line = node("tr");
      line.append(cell);
      body.append(line);
    }
    previous.disabled = state.page === 0;
    next.disabled = (state.page + 1) * pageSize >= filtered.length;
    status.textContent = filtered.length ? 
      (state.page * pageSize + 1) + "–" + (state.page * pageSize + chunk.length) + " of " + filtered.length.toLocaleString("en")
      : "0 results";
  }
  search.oninput = () => refresh(true);
  refresh(false);
}
function scanFilters(isVuln) {
  return {
    status: ["Status", Object.keys(totals.status_distribution), key("status")],
    severity: ["Severity", severity, key(isVuln ? "severity" : "highest_severity")],
    priority: ["Priority", priorities, key("remediation_priority")],
    kev: ["CISA KEV", ["Listed", "Unlisted", "Unknown"], d => {
      const rows = isVuln ? [d] : d.vulnerabilities;
      return rows.some(v => v.cisa_kev === true) ? "Listed" :
        rows.length && rows.every(v => v.cisa_kev === false) ? "Unlisted" : "Unknown";
    }],
    fix: ["Fix", ["Available", "Unavailable"], d =>
      (isVuln ? d.fixed_versions.length : d.recommended_fixed_version) ? "Available" : "Unavailable"]
  };
}
function methodology() {
  const box = node("article");
  for (const [heading, description] of [
    ["Detection", "Exact PyPI identities use PEP 503 names and PEP 440 versions. OSV and optional GitHub advisories supply package-specific evidence. Aliases explicitly linked by sources identify unique vulnerabilities."],
    ["Coverage", "No known vulnerabilities means enabled detection returned no applicable findings without an observed failure. Inconclusive results include failed queries, excluded inventory and intervals that could not be interpreted. Public PyPI misses can represent private packages."],
    ["CVSS", "The latest CVSS version takes precedence, followed by the highest score in that version. CVSS v2 uses its own severity bands."],
    ["EPSS and CISA KEV", "EPSS estimates the probability of exploitation in the wild within 30 days. KEV indicates observed exploitation. CISA due dates are provided for reference."],
    ["Priority", "P0 for KEV, P1 for critical or high severity with EPSS at or above " + percent(meta.epss_threshold) + ", P2 for other high and medium, P3 for low or none, and unassessed when severity data is missing."],
    ["Remediation", "Candidates come from published fixed boundaries and are checked against enabled detection sources. Compatibility, transitive resolution, reachability, asset exposure and business impact require separate analysis."],
    ["Offline reports", "This report is self-contained. External advisory links navigate only when selected. Offline scans use cached responses within the configured TTL."]
  ]) box.append(node("h3", heading), node("p", description));
  panel.append(box);
}
function openTab(tab, initial = {}) {
  panel.replaceChildren(node("h2", tab));
  for (const child of nav.children) {
    if (child.textContent === tab) child.setAttribute("aria-current", "page");
    else child.removeAttribute("aria-current");
  }
  if (tab === "Overview") overview();
  if (tab === "Dependencies") table(deps, depsColumns, {initial, filters:scanFilters(false), expand:d => details(d, [
    ...d.vulnerabilities.flatMap(v=>v.references), ...(d.public_metadata?.references || [])
  ])});
  if (tab === "Vulnerabilities") table(vulnerabilities, vulnColumns, {initial, filters:scanFilters(true), expand:v => details(v,v.references)});
  if (tab === "Remediation") table(deps.filter(d => d.vulnerability_count), remediationColumns, {
    initialSort:0, filters:scanFilters(false), expand:d => details(d,d.vulnerabilities.flatMap(v=>v.references))});
  if (tab === "Data Sources") table(report.source_status, [
    ["Source",key("source")],["Type",key("type")],["Status",key("status")],["Queries",key("queries")],
    ["Successes",key("successes")],["Errors",key("errors")],["Last query",key("last_query")],
    ["Time (s)",key("elapsed_seconds")],["Cache hits",key("cache_hits")],["Oldest cache response",key("oldest_cached_at")],
  ], {expand:s => details(s, [docs[s.source]].filter(Boolean))});
  if (tab === "Scan Errors") table(report.errors, [
    ["Dependency",key("dependency_id")],["Status",key("status")],["Message",key("message")]]);
  if (tab === "Methodology") methodology();
}
for (const tab of tabs) nav.append(button(tab, () => openTab(tab)));
document.getElementById("scan-meta").textContent = [
  meta.input_file_name, meta.scan_started_at, meta.scan_duration_seconds + " s", meta.scan_status,
  meta.sources_available.length + " sources available", "v" + meta.tool_version, "Scan " + meta.scan_id,
  meta.offline ? "Offline • cache TTL " + meta.cache_ttl_seconds + " s" : ""
].filter(Boolean).join("  ·  ");
document.getElementById("theme").onclick = event => {
  const light = document.documentElement.dataset.theme === "light";
  document.documentElement.dataset.theme = light ? "dark" : "light";
  event.currentTarget.textContent = light ? "Light theme" : "Dark theme";
};
document.getElementById("print").onclick = () => window.print();
openTab("Overview");
