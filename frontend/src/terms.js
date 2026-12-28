// Camada de vocabulário "um motor, duas peles" (Fase 7+).
// O MESMO engagement é chamado de "cliente" (consultoria) ou "unidade de
// negócio" (empresa). Centraliza os rótulos que mudam entre os dois modos,
// para não espalhar `isEmpresa ? ... : ...` pela UI.
export function terms(appMode) {
  const empresa = appMode === "empresa";
  return {
    empresa,
    // unidade organizadora (o engagement)
    unit: empresa ? "unidade de negócio" : "cliente",
    Unit: empresa ? "Unidade de negócio" : "Cliente",
    units: empresa ? "unidades de negócio" : "clientes",
    Units: empresa ? "Unidades de negócio" : "Clientes",
    // formas curtas / parentéticas
    unitsShort: empresa ? "Unidades" : "Clientes",
    unitParen: empresa ? "unidade(s)" : "cliente(s)",
    unitsAll: empresa ? "todas as unidades" : "todos os clientes",
    // visão consolidada
    portfolio: empresa ? "Risco corporativo" : "Carteira de clientes",
    topUnits: empresa ? "Unidades com maior risco" : "Clientes com maior risco",
    // priorização ponderada pelo valor
    prioritizeAmong: empresa ? "entre unidades" : "entre clientes",
    // valor de negócio do ativo
    valueHint: empresa
      ? "Criticidade de negócio da unidade (Prioritize — Assign value)."
      : "Valor de negócio do cliente (Prioritize — Assign value).",
  };
}
