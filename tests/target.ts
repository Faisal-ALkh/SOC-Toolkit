export const live = process.env.SOC_LIVE === "1";
export const baseURL = live
  ? "https://faisal-alkh.github.io/SOC-Toolkit/"
  : "http://127.0.0.1:4173/SOC-Toolkit/";
