import React from "react";
import {
  Globe, ShieldCheck, ShieldAlert, Footprints, FileSearch, Droplets,
  RadioTower, ScanLine, Factory, Bug, Webhook, BrainCircuit, Server,
  KeyRound, BadgeCheck, Swords, Lock, Database, Settings, Stethoscope,
  RefreshCw, LayoutGrid, Mail, TriangleAlert, Info, Plug, Cpu, Boxes,
  Network, User, Trash2,
} from "lucide-react";

// Mapa central nome -> ícone (Lucide, linha arredondada, embutido no build:
// funciona offline, sem CDN e sem atribuição). Os dados (tools.js, GROUPS,
// TYPE_ICON) guardam só a CHAVE de texto; a renderização é centralizada aqui.
const MAP = {
  // coletores / capacidades
  assets: Network, osint: Footprints, netdef: ShieldCheck, exposure: FileSearch,
  leaks: Droplets, ports: RadioTower, webscan: ScanLine, vulnscan: ShieldAlert,
  ot: Factory, webexp: Bug, apiexp: Webhook, aiapp: BrainCircuit, mcp: Server,
  creds: KeyRound, validate: BadgeCheck, validate_adv: Swords,
  // grupos do Admin
  access: Lock, data: Database, system: Settings, health: Stethoscope,
  // navegação
  cycle: RefreshCw, overview: LayoutGrid, settings: Settings,
  user: User, trash: Trash2,
  // tipos de achado (TYPE_ICON)
  k_vuln: ShieldAlert, k_ports: Plug, k_web: Globe, k_tech: Cpu, k_assets: Boxes,
  k_emails: Mail, k_exposure: TriangleAlert, k_ot: Factory, k_leaks: Droplets,
  k_other: Info,
};

export default function Icon({ name, size = 18, strokeWidth = 2, className, style }) {
  const C = MAP[name] || Info;
  return (
    <C size={size} strokeWidth={strokeWidth} className={className}
       style={style} aria-hidden="true" />
  );
}
