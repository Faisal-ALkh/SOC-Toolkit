import { mkdir, writeFile } from "node:fs/promises";
const dest = new URL("../public/network/", import.meta.url);
await mkdir(dest, { recursive: true });
const published = "https://faisal-alkh.github.io/SOC-Toolkit/network/";
const source =
  "https://raw.githubusercontent.com/disposable/disposable-email-domains/master/";
async function get(url) {
  const r = await fetch(url, {
    redirect: "error",
    signal: AbortSignal.timeout(25000),
  });
  if (!r.ok) throw Error("Disposable domain snapshot HTTP " + r.status);
  const s = await r.text();
  if (s.length > 8000000) throw Error("Oversized data");
  return s;
}
for (const base of [source, published]) {
  const name = "disposable-domains.txt",
    license = "disposable-LICENSE.txt";
  try {
    const [text, terms] = await Promise.all([
      get(base + (base === source ? "domains.txt" : name)),
      get(base + (base === source ? "LICENSE" : license)),
    ]);
    if (
      !terms.includes("MIT License") ||
      !terms.includes("Copyright") ||
      text.length < 100000 ||
      !text.includes("\nmailinator.com\n") ||
      text.includes("\ngmail.com\n")
    )
      throw Error("Invalid list or license");
    await writeFile(new URL(license, dest), terms);
    await writeFile(new URL(name, dest), text);
    console.log("Prepared local disposable domain list", text.length);
    break;
  } catch (e) {
    console.warn(e.message);
    if (base === published)
      console.warn("Email list unavailable. Remaining checks can still run.");
  }
}
