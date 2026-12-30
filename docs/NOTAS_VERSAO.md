# EXPOZ: notas da versão

## Versão 0.2.0

### Novidades

- **Novo painel do cliente.** Página única, com a visão executiva em cima e a técnica
  embaixo. O nível de risco aparece na escala real, até 25.
- **Prazos de correção à vista.** O topo do painel mostra quantos achados estão com o
  prazo (SLA) vencido e quantos vencem em breve. A fila de remediação ganhou uma coluna
  com o prazo de cada achado.
- **Painel em inglês.** Telas e análises automáticas aparecem em inglês quando esse
  idioma é escolhido.
- **Exportação em planilha.** As telas Causa-raiz e Remediação exportam para Excel
  (.xlsx). Em Remediação, a planilha traz só os achados do filtro em uso.
- **Topologia em apresentação.** No PowerPoint exportado, os nomes ficam dentro das
  formas, o tamanho acompanha a quantidade de achados e há uma legenda com as cores
  de risco.

### Correções

- **Verificação de vulnerabilidades web.** Em algumas instalações, a base de verificações
  não era baixada e essa etapa terminava sem resultados. Recomendamos repetir os scans
  web que não trouxeram achados nessa etapa.
- **Textos dos relatórios.** Corrigimos acentos nos nomes das categorias e nos
  destaques, e retiramos um marcador vazio no fim do relatório consolidado.

### Bom saber

- Quem já personalizou o painel do cliente mantém a própria disposição. Para ver a
  nova, use "Restaurar padrão".
- Os títulos dos achados e os relatórios continuam em português.
- O indicador Cobertura mostra "Sem informações" até o cálculo ser incluído em uma
  próxima versão.
