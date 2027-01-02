import { mask } from "./engine";
import { emptyMemory, type Data } from "./types";
const memory = emptyMemory();
// Example entities must never resolve to real names from the investigation.
const examples = emptyMemory();
self.onmessage = ({ data }: { data: { revision: number; input: Data } }) => {
  const { revision, input } = data;
  try {
    const report = mask(input, input.sample ? examples : memory);
    self.postMessage({ revision, report: { ...report, memory: undefined } });
  } catch {
    // No exceptions or analyst-supplied content are logged.
    self.postMessage({
      revision,
      error:
        "Could not process this text. Review the format and rules, then try Mask again.",
    });
  }
};
