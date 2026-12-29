import React, { useEffect, useState, useCallback } from "react";
import { tr } from "./i18n.js";
import { api } from "./api.js";
import { fmtDateTime } from "./branding.js";
import Icon from "./Icon.jsx";

// Protocolos industriais/IoT (nomes de protocolo são permitidos na UI).
const PROTO_LABEL = {
  modbus: "Modbus", s7: "Siemens S7", enip: "EtherNet/IP (CIP)",
  bacnet: "BACnet", mqtt: "MQTT", mqtt_tls: "MQTT/TLS",
};
// Nível Purdue ESTIMADO a partir do protocolo (não é afirmação do dispositivo).
const PURDUE = {
  modbus: ["Nível 1", tr("Controle básico (PLC/RTU)")],
  s7: ["Nível 1", tr("Controle básico (PLC/RTU)")],
  enip: ["Nível 1", tr("Controle básico (PLC/RTU)")],
  bacnet: ["Nível 2", tr("Supervisão / automação predial")],
  mqtt: ["Nível 3", tr("Operações / IoT (mensageria)")],
  mqtt_tls: ["Nível 3", tr("Operações / IoT (mensageria)")],
};
const CTRL = ["modbus", "s7", "enip"];

function criticality(d) {
  const pub = d.exposure === "público";
  const ctrl = CTRL.includes(d.protocol);
  if (d.anon_open || (pub && ctrl)) return [tr("Crítica"), "#7f1d1d"];
  if (pub) return [tr("Alta"), "#b91c1c"];
  return [tr("Média"), "#c2410c"];
}

function Badge({ bg, children }) {
  return <span style={{ display: "inline-block", padding: "2px 8px", borderRadius: 4,
    fontSize: 10.5, fontWeight: 700, color: "#fff", background: bg }}>{children}</span>;
}
function Tint({ color, children }) {
  return <span style={{ display: "inline-block", padding: "2px 8px", borderRadius: 4,
    fontSize: 11, fontWeight: 600, color, background: color + "1f" }}>{children}</span>;
}

export default function OtIot({ engagement }) {
  const [finds, setFinds] = useState(null);
  const [msg, setMsg] = useState("");
  const [open, setOpen] = useState(null);

  const load = useCallback(async () => {
    try { setFinds(await api.listFindings(engagement.id)); }
    catch (e) { setMsg(e.message); }
  }, [engagement.id]);
  useEffect(() => { load(); }, [load]);

  const banner = (
    <span className="otbanner"><Icon name="eye" size={13} /> {tr("Somente leitura — nunca escreve no dispositivo, nunca muda estado.")}</span>
  );

  if (finds == null) return <div className="muted">{tr("Carregando…")}</div>;

  const devs = finds.filter((f) => f.data?.ot).map((f) => ({ f, d: f.data || {} }));

  if (devs.length === 0) {
    return (
      <div>
        <h1 style={{ fontSize: 22, margin: "0 0 3px" }}>{tr("OT / IoT")} {banner}</h1>
        {msg && <div className="err">{msg}</div>}
        <p className="muted" style={{ marginTop: 14 }}>
          {tr("Nenhum dispositivo OT/IoT identificado ainda. Rode o")} <b>{tr("Inventário OT/IoT")}</b> {tr("na aba Topologia ou uma varredura OT para mapear os protocolos industriais (Modbus, Siemens S7, EtherNet/IP, BACnet, MQTT).")}
        </p>
      </div>
    );
  }

  const nPublic = devs.filter((x) => x.d.exposure === "público").length;
  const nCrit = devs.filter((x) => criticality(x.d)[0] === tr("Crítica")).length;
  const nProto = new Set(devs.map((x) => x.d.protocol)).size;

  return (
    <div>
      <h1 style={{ fontSize: 22, margin: "0 0 3px" }}>{tr("OT / IoT")} {banner}</h1>
      <div className="muted" style={{ fontSize: 13, marginBottom: 14 }}>
        {tr("Inventário de dispositivos industriais e IoT identificados por leitura passiva de protocolo.")}
      </div>
      {msg && <div className="err">{msg}</div>}

      <div className="ottiles">
        <div className="ottile"><div className="n">{devs.length}</div><div className="l">{tr("Dispositivos")}</div></div>
        <div className="ottile"><div className="n" style={{ color: nPublic ? "#b91c1c" : undefined }}>{nPublic}</div><div className="l">{tr("Públicos")}</div></div>
        <div className="ottile"><div className="n">{nProto}</div><div className="l">{tr("Protocolos")}</div></div>
        <div className="ottile"><div className="n" style={{ color: nCrit ? "#7f1d1d" : undefined }}>{nCrit}</div><div className="l">{tr("Críticos")}</div></div>
      </div>

      <div className="card" style={{ padding: 0, overflow: "hidden" }}>
        <table className="t">
          <thead><tr>
            <th>{tr("Host / IP")}</th><th>{tr("Protocolo")}</th><th>{tr("Fornecedor")}</th>
            <th>{tr("Produto")}</th><th>{tr("Firmware")}</th><th>{tr("Purdue")}</th>
            <th>{tr("Exposição")}</th><th>{tr("Criticidade")}</th>
          </tr></thead>
          <tbody>
            {devs.map(({ f, d }, i) => {
              const [pl, pdesc] = PURDUE[d.protocol] || ["—", ""];
              const [cl, cc] = criticality(d);
              const isOpen = open === (f.id || i);
              return (
                <React.Fragment key={f.id || i}>
                  <tr className="click" onClick={() => setOpen(isOpen ? null : (f.id || i))}>
                    <td className="mono">{f.target}{f.port ? `:${f.port}` : ""}</td>
                    <td><Tint color="#2563eb">{PROTO_LABEL[d.protocol] || d.protocol}</Tint></td>
                    <td>{d.vendor || "—"}</td>
                    <td>{d.product || "—"}</td>
                    <td className="mono">{d.firmware || "—"}</td>
                    <td><Tint color="#475569">{pl}</Tint></td>
                    <td>{d.exposure === "público" ? <Badge bg="#b91c1c">{tr("público")}</Badge> : <Badge bg="#475569">{tr("interno")}</Badge>}</td>
                    <td><Badge bg={cc}>{cl}</Badge></td>
                  </tr>
                  {isOpen && (
                    <tr className="detail"><td colSpan={8}>
                      <table className="ovtbl"><tbody>
                        <tr><td className="sec" colSpan={2}>{tr("Visão geral")}</td></tr>
                        <tr><td className="k">{tr("Nome")}</td><td>{f.target}{f.port ? ` · ${tr("porta")} ${f.port}` : ""}</td></tr>
                        <tr><td className="k">{tr("Protocolo")}</td><td>{PROTO_LABEL[d.protocol] || d.protocol}{f.port ? ` / ${f.port}` : ""} — {tr("leitura de identidade")}</td></tr>
                        <tr><td className="k">{tr("Nível Purdue")}</td><td>{pl}{pdesc ? ` — ${pdesc}` : ""}<span className="est">{tr("estimado pelo protocolo")}</span></td></tr>
                        <tr><td className="k">{tr("Exposição")}</td><td>{d.exposure === "público" ? <Badge bg="#b91c1c">{tr("público")}</Badge> : <Badge bg="#475569">{tr("interno")}</Badge>}{d.anon_open ? "  " + tr("· sem autenticação aparente") : ""}</td></tr>
                        <tr><td className="k">{tr("Criticidade")}</td><td><Badge bg={cc}>{cl}</Badge></td></tr>
                        <tr><td className="sec" colSpan={2}>{tr("Identidade")}</td></tr>
                        <tr><td className="k">{tr("Fornecedor")}</td><td>{d.vendor || "—"}</td></tr>
                        <tr><td className="k">{tr("Produto")}</td><td>{d.product || "—"}</td></tr>
                        <tr><td className="k">{tr("Firmware")}</td><td>{d.firmware || "—"}</td></tr>
                        <tr><td className="k">{tr("Porta")}</td><td>{f.port ? `${f.port}/tcp` : "—"}</td></tr>
                        <tr><td className="k">{tr("Visto por último")}</td><td>{f.last_seen ? fmtDateTime(f.last_seen) : (f.created_at ? fmtDateTime(f.created_at) : "—")}</td></tr>
                        {(d.note || f.raw) && <tr><td className="k">{tr("Evidência")}</td><td className="mono" style={{ whiteSpace: "pre-wrap" }}>{d.note || f.raw}</td></tr>}
                      </tbody></table>
                    </td></tr>
                  )}
                </React.Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
