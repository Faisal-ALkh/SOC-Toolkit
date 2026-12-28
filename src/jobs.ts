import { bake } from "./recipe";
import { decode } from "./codec";
import { extract } from "./ioc";
import { render, split } from "./query";
self.onmessage = ({ data: d }) => {
  try {
    if (d.job === "bake") self.postMessage(bake(d.input, d.steps));
    else if (d.job === "render") {
      const batches = split(d.rows, d.c.count);
      self.postMessage(
        d.platforms.map((p: "Splunk" | "Elastic") => {
          try {
            const queries = batches.map((rows) => ({
              count: rows.length,
              text: render(p, rows as typeof d.rows, d.c, d.t),
            }));
            return { p, queries };
          } catch (error) {
            // Never return a partial set of batches for a platform.
            return { p, queries: [], error: (error as Error).message };
          }
        }),
      );
    } else
      self.postMessage(
        d.job === "decode"
          ? decode(d.input, d.f, d.e, d.depth)
          : extract(d.input, d.mixed, d.format),
      );
  } catch (e) {
    self.postMessage({ error: (e as Error).message });
  }
};
