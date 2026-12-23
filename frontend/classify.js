const rules = [
  ["Restricted","PAN-like identifier",/\b[A-Z]{5}[0-9]{4}[A-Z]\b/i],
  ["Restricted","Aadhaar-like identifier",/\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b/],
  ["Restricted","Health or financial terms",/\b(patient|diagnos(?:is|ed)|medical record|bank account|account number)\b/i],
  ["Confidential","Indian mobile number",/(?:^|[^\d])(?:\+?91[ -]?)?[6-9]\d{4}[ -]?\d{5}(?!\d)/],
  ["Internal","Email address",/\b[^\s@]+@[^\s@]+\.[A-Za-z]{2,}\b/],
];
export function classifyText(text) {
  const matches = rules.filter(r => r[2].test(text));
  return {level:matches[0]?.[0] || "Public",reason:matches.map(r=>r[1]).join(", ") || "No configured pattern matched"};
}
export async function classify(file,bytes) {
  const conservative = {level:"Restricted",reason:"Full text unavailable for inspection"};
  if (/\.pdf$/i.test(file.name)) {
    let doc;
    try {
      const pdf = await import("./vendor/pdf.min.mjs");
      pdf.GlobalWorkerOptions.workerSrc = new URL("./vendor/pdf.worker.min.mjs",import.meta.url).href;
      doc = await pdf.getDocument({data:bytes.slice(0),isEvalSupported:false,useSystemFonts:true}).promise;
      if (doc.numPages > 40) return conservative;
      const parts = [];
      for(let i=1;i<=doc.numPages;i++){
        const page = await doc.getPage(i);
        const text = (await page.getTextContent()).items.map(x=>x.str || "").join(" ");
        // Raster images may contain sensitive text that the PDF text layer omits.
        const ops = await page.getOperatorList();
        const imageOps = new Set(Object.entries(pdf.OPS).filter(([k])=>k.toLowerCase().includes("image")).map(([,v])=>v));
        if (!text.trim() || ops.fnArray.some(op=>imageOps.has(op))) return conservative;
        parts.push(text);
      }
      return classifyText(parts.join("\n"));
    } catch { return conservative; }
    finally { if(doc) await doc.destroy(); }
  }
  if (!/\.(txt|csv|md|json|log|tsv)$/i.test(file.name)) return conservative;
  try {
    const text = new TextDecoder("utf-8",{fatal:true}).decode(bytes);
    return /[\x00-\x08]/.test(text) ? conservative : classifyText(text);
  } catch { return conservative; }
}
