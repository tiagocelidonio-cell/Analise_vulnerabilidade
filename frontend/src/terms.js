// Camada de vocabulário "um motor, duas peles" (Fase 7+).
// O MESMO engagement é chamado de "cliente" (consultoria) ou "unidade de
// negócio" (empresa). Centraliza os rótulos que mudam entre os dois modos,
// para não espalhar `isEmpresa ? ... : ...` pela UI.
import { tr } from "./i18n.js";

export function terms(appMode) {
  const empresa = appMode === "empresa";
  return {
    empresa,
    // unidade organizadora (o engagement)
    unit: tr(empresa ? "unidade de negócio" : "cliente"),
    Unit: tr(empresa ? "Unidade de negócio" : "Cliente"),
    units: tr(empresa ? "unidades de negócio" : "clientes"),
    Units: tr(empresa ? "Unidades de negócio" : "Clientes"),
    // formas curtas / parentéticas
    unitsShort: tr(empresa ? "Unidades" : "Clientes"),
    unitParen: tr(empresa ? "unidade(s)" : "cliente(s)"),
    unitsAll: tr(empresa ? "todas as unidades" : "todos os clientes"),
    // visão consolidada
    portfolio: tr(empresa ? "Risco corporativo" : "Carteira de clientes"),
    topUnits: tr(empresa ? "Unidades com maior risco" : "Clientes com maior risco"),
    // priorização ponderada pelo valor
    prioritizeAmong: tr(empresa ? "entre unidades" : "entre clientes"),
    // valor de negócio do ativo
    valueHint: tr(empresa
      ? "Criticidade de negócio da unidade (Prioritize — Assign value)."
      : "Valor de negócio do cliente (Prioritize — Assign value)."),
  };
}
