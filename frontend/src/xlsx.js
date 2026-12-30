// Geração de XLSX no navegador SEM depender da SheetJS (o pacote `xlsx` do npm
// arrasta CVEs conhecidas — inaceitável num produto que escaneia CVE). Montamos
// o pacote OpenXML mínimo (um .xlsx é um ZIP de XMLs) com o jszip, que já está
// na árvore (transitivo do pptxgenjs) e é mantido. Strings vão como inlineStr
// (dispensa sharedStrings) e números como célula numérica.

function colLetter(n) { // 1-based -> A, B, ... Z, AA, ...
  let s = "";
  while (n > 0) { const m = (n - 1) % 26; s = String.fromCharCode(65 + m) + s; n = Math.floor((n - 1) / 26); }
  return s;
}

function esc(v) {
  return String(v)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    // remove caracteres de controle inválidos em XML 1.0 (exceto \t \n \r)
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, "");
}

function sheetXml(rows, cols) {
  const colsXml = (cols && cols.length)
    ? `<cols>${cols.map((w, i) => `<col min="${i + 1}" max="${i + 1}" width="${w}" customWidth="1"/>`).join("")}</cols>`
    : "";
  const body = rows.map((row, r) => {
    const cells = (row || []).map((val, c) => {
      const ref = colLetter(c + 1) + (r + 1);
      if (val === null || val === undefined || val === "") return `<c r="${ref}"/>`;
      if (typeof val === "number" && isFinite(val)) return `<c r="${ref}" t="n"><v>${val}</v></c>`;
      return `<c r="${ref}" t="inlineStr"><is><t xml:space="preserve">${esc(val)}</t></is></c>`;
    }).join("");
    return `<row r="${r + 1}">${cells}</row>`;
  }).join("");
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n` +
    `<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">${colsXml}<sheetData>${body}</sheetData></worksheet>`;
}

const safeSheetName = (name, i) =>
  (String(name || "").replace(/[\[\]:*?/\\]/g, "-").slice(0, 31) || `Planilha${i + 1}`);

function workbookXml(sheets) {
  const s = sheets.map((sh, i) =>
    `<sheet name="${esc(safeSheetName(sh.name, i))}" sheetId="${i + 1}" r:id="rId${i + 1}"/>`).join("");
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n` +
    `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" ` +
    `xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>${s}</sheets></workbook>`;
}

function workbookRels(sheets) {
  const r = sheets.map((_, i) =>
    `<Relationship Id="rId${i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet${i + 1}.xml"/>`).join("");
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n` +
    `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">${r}</Relationships>`;
}

function contentTypes(sheets) {
  const o = sheets.map((_, i) =>
    `<Override PartName="/xl/worksheets/sheet${i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`).join("");
  return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n` +
    `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
    `<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
    `<Default Extension="xml" ContentType="application/xml"/>` +
    `<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>` +
    `${o}</Types>`;
}

const rootRels = () =>
  `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n` +
  `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
  `<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>`;

// Monta os bytes do .xlsx (Blob) a partir de sheets=[{name, rows, cols?}].
// rows = array de arrays; a primeira linha é o cabeçalho. Exportado para testes.
export async function buildXlsxBlob(sheets) {
  const JSZip = (await import("jszip")).default;
  const zip = new JSZip();
  zip.file("[Content_Types].xml", contentTypes(sheets));
  zip.file("_rels/.rels", rootRels());
  zip.file("xl/workbook.xml", workbookXml(sheets));
  zip.file("xl/_rels/workbook.xml.rels", workbookRels(sheets));
  sheets.forEach((sh, i) => zip.file(`xl/worksheets/sheet${i + 1}.xml`, sheetXml(sh.rows || [], sh.cols)));
  return zip.generateAsync({
    type: "blob",
    mimeType: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  });
}

// Gera e dispara o download do .xlsx no navegador.
export async function downloadXlsx(filename, sheets) {
  const blob = await buildXlsxBlob(sheets);
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename.toLowerCase().endsWith(".xlsx") ? filename : `${filename}.xlsx`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

// Expostas para validação/reuso.
export const _internals = { sheetXml, workbookXml, workbookRels, contentTypes, rootRels, colLetter };
