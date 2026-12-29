// Cliente da API EXPOZ.
// Base padrao: "/api" (mesma origem do painel). O servidor do painel (Vite)
// repassa /api/* para a API internamente, entao o navegador so usa a porta
// 5173 — nao precisa alcancar a 8000. Pode-se forcar outro endereco com
// VITE_API_URL (ex: atras de um dominio/HTTPS proprio).
const BASE = import.meta.env.VITE_API_URL || "/api";
const TOKEN_KEY = "expoz_token";

// Monta a query string das opcoes do relatorio (?min_sev=...&evidence=false...).
function _reportQs(opt) {
  if (!opt) return "";
  const p = [];
  if (opt.min_sev) p.push(`min_sev=${opt.min_sev}`);
  for (const k of ["methodology", "matrix", "targets", "evidence"]) {
    if (opt[k] === false) p.push(`${k}=false`);
  }
  if (opt.topology_image) p.push("topology_image=true");
  return p.length ? "&" + p.join("&") : "";
}

export function getToken() {
  try { return localStorage.getItem(TOKEN_KEY); } catch { return null; }
}
export function setToken(t) {
  try { t ? localStorage.setItem(TOKEN_KEY, t) : localStorage.removeItem(TOKEN_KEY); } catch {}
}

async function req(path, opts = {}) {
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  const token = getToken();
  if (token) headers["Authorization"] = `Bearer ${token}`;

  const res = await fetch(BASE + path, { ...opts, headers });
  if (res.status === 401) {
    setToken(null);
    throw new Error("Sessão expirada. Faça login novamente.");
  }
  if (!res.ok) {
    const detail = await res.json().catch(() => ({}));
    throw new Error(detail.detail || `Erro ${res.status}`);
  }
  return res.status === 204 ? null : res.json();
}

export const api = {
  base: BASE,
  // auth
  login: async (email, password) => {
    const r = await req("/auth/login", {
      method: "POST", body: JSON.stringify({ email, password }),
    });
    setToken(r.access_token);
    return r;
  },
  me: () => req("/auth/me"),
  appConfig: () => req("/auth/config"),  // { app_mode } — publico, p/ a UI adaptar
  workerHealth: () => req("/health/worker"),
  diagnosticsTools: () => req("/diagnostics/tools"),
  diagnosticsFunctional: () => req("/diagnostics/functional"),
  updateMe: (body) => req("/auth/me", { method: "PATCH", body: JSON.stringify(body) }),
  getConfig: () => req("/config"),
  getAudit: () => req("/audit"),
  governance: () => req("/governance"),
  auditConfig: () => req("/audit/config"),
  auditSetEnabled: (enabled) => req("/audit/config", { method: "PUT", body: JSON.stringify({ enabled }) }),
  auditPurge: (olderThanDays) => req(
    `/audit${olderThanDays ? `?older_than_days=${olderThanDays}` : ""}`, { method: "DELETE" }),
  updateConfig: (body) => req("/config", { method: "PUT", body: JSON.stringify(body) }),
  logout: () => setToken(null),
  listUsers: () => req("/auth/users"),
  createUser: (body) => req("/auth/users", { method: "POST", body: JSON.stringify(body) }),
  updateUser: (id, body) => req(`/auth/users/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  deleteUser: (id) => req(`/auth/users/${id}`, { method: "DELETE" }),
  resetUserPassword: (id, new_password) => req(`/auth/users/${id}/reset-password`,
    { method: "POST", body: JSON.stringify({ new_password }) }),
  saveTopologyImage: (id, image) => req(`/engagements/${id}/topology-image`,
    { method: "PUT", body: JSON.stringify({ image }) }),
  revalidateExposure: (id) => req(`/engagements/${id}/revalidate-exposure`, { method: "POST" }),
  netlookup: (target) => req(`/netlookup?target=${encodeURIComponent(target)}`),
  listWordlists: () => req("/wordlists"),
  getWordlist: (id) => req(`/wordlists/${id}`),
  createWordlist: (body) => req("/wordlists", { method: "POST", body: JSON.stringify(body) }),
  updateWordlist: (id, body) => req(`/wordlists/${id}`, { method: "PUT", body: JSON.stringify(body) }),
  deleteWordlist: (id) => req(`/wordlists/${id}`, { method: "DELETE" }),
  overview: () => req("/overview"),
  getIntegrations: () => req("/integrations"),
  updateIntegrations: (updates) => req("/integrations", { method: "PUT", body: JSON.stringify({ updates }) }),
  createCustomIntegration: (body) => req("/integrations/custom", { method: "POST", body: JSON.stringify(body) }),
  updateCustomIntegration: (id, body) => req(`/integrations/custom/${id}`, { method: "PUT", body: JSON.stringify(body) }),
  deleteCustomIntegration: (id) => req(`/integrations/custom/${id}`, { method: "DELETE" }),
  testCustomIntegration: (body) => req("/integrations/custom/test", { method: "POST", body: JSON.stringify(body) }),
  testSavedCustomIntegration: (id) => req(`/integrations/custom/${id}/test`, { method: "POST" }),
  scanSteps: () => req("/scan/steps"),
  scanLog: (id) => req(`/scans/${id}/log`),
  intelRelevant: () => req("/intel/relevant"),
  engagementRelevantCves: (id) => req(`/engagements/${id}/relevant-cves`),
  cveStatus: () => req("/cve/status"),
  cveRecent: (limit = 30) => req(`/cve/recent?limit=${limit}`),
  cveUpdate: (full = false, resume = false) =>
    req(`/cve/update?full=${full}&resume=${resume}`, { method: "POST" }),
  cveIncremental: () => req(`/cve/update?incremental=true`, { method: "POST" }),
  cveSearch: (params) => req(`/cve/search?${new URLSearchParams(params).toString()}`),
  cveImportCancel: () => req("/cve/import/cancel", { method: "POST" }),
  cveSchedule: () => req("/cve/schedule"),
  cveScheduleSet: (body) => req("/cve/schedule", { method: "PUT", body: JSON.stringify(body) }),
  overviewReportHtmlUrl: () => `${BASE}/overview/report.html?token=${getToken() || ""}`,
  overviewReportPdfUrl: () => `${BASE}/overview/report.pdf?token=${getToken() || ""}`,
  overviewBenchmarkHtmlUrl: () => `${BASE}/overview/benchmark.html?token=${getToken() || ""}`,
  overviewBenchmarkPdfUrl: () => `${BASE}/overview/benchmark.pdf?token=${getToken() || ""}`,
  // engagements
  listEngagements: () => req("/engagements"),
  createEngagement: (body) =>
    req("/engagements", { method: "POST", body: JSON.stringify(body) }),
  getEngagement: (id) => req(`/engagements/${id}`),
  updateEngagement: (id, body) =>
    req(`/engagements/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  deleteEngagement: (id) => req(`/engagements/${id}`, { method: "DELETE" }),
  listScans: (id) => req(`/engagements/${id}/scans`),
  createScan: (id, body) =>
    req(`/engagements/${id}/scans`, { method: "POST", body: JSON.stringify(body) }),
  getScan: (sid) => req(`/scans/${sid}`),
  cancelScan: (sid) => req(`/scans/${sid}/cancel`, { method: "POST" }),
  pauseScan: (sid) => req(`/scans/${sid}/pause`, { method: "POST" }),
  resumeScan: (sid) => req(`/scans/${sid}/resume`, { method: "POST" }),
  deleteScan: (sid, delFindings = false) => req(`/scans/${sid}?delete_findings=${delFindings}`, { method: "DELETE" }),
  deleteFindings: (id, ids) => req(`/engagements/${id}/findings/delete`, { method: "POST", body: JSON.stringify({ ids }) }),
  updateFinding: (fid, body) => req(`/findings/${fid}`, { method: "PATCH", body: JSON.stringify(body) }),
  bulkUpdateFindings: (id, body) => req(`/engagements/${id}/findings/bulk`, { method: "POST", body: JSON.stringify(body) }),
  reenrichCves: (id) => req(`/engagements/${id}/reenrich-cves`, { method: "POST" }),
  credSurfaces: (id) => req(`/engagements/${id}/cred-surfaces`),
  smartWordlist: (id) => req(`/engagements/${id}/smart-wordlist`, { method: "POST" }),
  reachTest: (id, checks) => req(`/engagements/${id}/reach-test`, { method: "POST", body: JSON.stringify({ checks }) }),
  agentPlan: (id) => req(`/engagements/${id}/agent/plan`),
  listFindings: (id) => req(`/engagements/${id}/findings`),
  risk: (id) => req(`/engagements/${id}/risk`),
  rootCauses: (id) => req(`/engagements/${id}/root-causes`),
  assets: (id) => req(`/engagements/${id}/assets`),
  setAssetValue: (id, target, value) => req(`/engagements/${id}/assets/value`, { method: "POST", body: JSON.stringify({ target, value }) }),
  surface: (id) => req(`/engagements/${id}/surface`),
  topology: (id) => req(`/engagements/${id}/topology`),
  validate: (id, opts = {}) =>
    req(`/engagements/${id}/validate`, {
      method: "POST",
      body: JSON.stringify({
        intrusive: !!opts.intrusive,
        targets: opts.targets || [],
      }),
    }),
  retest: (id) => req(`/engagements/${id}/retest`, { method: "POST" }),
  trend: (id) => req(`/engagements/${id}/trend`),
  setMonitor: (id, body) => req(`/engagements/${id}/monitor`, { method: "PUT", body: JSON.stringify(body) }),
  recheckExploits: (id) => req(`/engagements/${id}/recheck-exploits`, { method: "POST" }),
  // documentos do engagement
  listDocuments: (id) => req(`/engagements/${id}/documents`),
  uploadDocument: async (id, file, kind) => {
    const fd = new FormData();
    fd.append("kind", kind);
    fd.append("file", file);
    const token = getToken();
    const res = await fetch(`${BASE}/engagements/${id}/documents`, {
      method: "POST", body: fd,
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      throw new Error(d.detail || `Erro ${res.status}`);
    }
    return res.json();
  },
  documentUrl: (docId) => `${BASE}/documents/${docId}?token=${getToken() || ""}`,
  deleteDocument: (docId) => req(`/documents/${docId}`, { method: "DELETE" }),
  postexploit: (id) => req(`/engagements/${id}/postexploit`),
  // relatorios: token no query para abrir em nova aba + opcoes de conteudo
  reportHtmlUrl: (id, opt) => `${BASE}/engagements/${id}/report.html?token=${getToken() || ""}${_reportQs(opt)}`,
  reportPdfUrl: (id, opt) => `${BASE}/engagements/${id}/report.pdf?token=${getToken() || ""}${_reportQs(opt)}`,
};
