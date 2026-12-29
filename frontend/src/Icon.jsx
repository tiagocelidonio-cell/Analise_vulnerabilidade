import React from "react";
import {
  Globe, ShieldCheck, ShieldAlert, Footprints, FileSearch, Droplets,
  RadioTower, ScanLine, Factory, Bug, Webhook, BrainCircuit, Server,
  KeyRound, BadgeCheck, Swords, Lock, Database, Settings, Stethoscope,
  RefreshCw, LayoutGrid, Mail, TriangleAlert, Info, Plug, Cpu, Boxes,
  Network, User, Trash2,
  Plus, MoreVertical, X, Shield, UserCog, Search, Download, FileText,
  Crosshair, Camera, Image as ImageIcon, Eye, EyeOff, Play, Pause, Square,
  Zap, BarChart3, Maximize2, Minimize2, Check, CircleStop, Share2, UserPlus,
  FlaskConical, Folder, Sun, Moon, Circle, CircleCheck, CircleX, Pencil,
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
  cycle: RefreshCw, overview: LayoutGrid, settings: Settings, sun: Sun, moon: Moon,
  user: User, trash: Trash2,
  // ações / botões
  plus: Plus, kebab: MoreVertical, close: X, key: KeyRound, shield: Shield,
  userrole: UserCog, useradd: UserPlus, search: Search, download: Download,
  report: FileText, target: Crosshair, camera: Camera, image: ImageIcon,
  eye: Eye, eyeoff: EyeOff, play: Play, pause: Pause, stop: CircleStop,
  zap: Zap, chart: BarChart3, expand: Maximize2, collapse: Minimize2,
  check: Check, refresh: RefreshCw, share: Share2, flask: FlaskConical,
  mail: Mail, folder: Folder, ssh: Lock, globe: Globe, lock: Lock,
  warn: TriangleAlert, circle: Circle, okcircle: CircleCheck, xcircle: CircleX,
  edit: Pencil,
  // tipos de achado (TYPE_ICON)
  k_vuln: ShieldAlert, k_ports: Plug, k_web: Globe, k_tech: Cpu, k_assets: Boxes,
  k_emails: Mail, k_exposure: TriangleAlert, k_ot: Factory, k_leaks: Droplets,
  k_other: Info,
  info: Info,
};

export default function Icon({ name, size = 18, strokeWidth = 2, className, style }) {
  const C = MAP[name] || Info;
  return (
    <C size={size} strokeWidth={strokeWidth} className={className}
       style={style} aria-hidden="true" />
  );
}
