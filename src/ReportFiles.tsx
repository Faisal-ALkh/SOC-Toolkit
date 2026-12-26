import { useLayoutEffect, useRef, useState } from "react";
import { parseReport } from "./Reports";

const maxBytes = 1_000_000;
const countError = "Select one to three JSON reports.";
const sizeError = "Each report must be 1 MB or smaller.";

export function parseReportFiles(texts: string[]) {
  if (texts.length < 1 || texts.length > 3) throw Error(countError);
  const reports = texts.map((text) => {
    if (
      text.length > maxBytes ||
      new TextEncoder().encode(text).length > maxBytes
    )
      throw Error(sizeError);
    return parseReport(text.replace(/^\uFEFF/, ""));
  });
  if (new Set(reports.map(({ card }) => card.name)).size !== reports.length)
    throw Error("Choose only one report per provider.");
  const first = reports[0].row;
  if (
    reports.some(
      ({ row }) => first.type !== row.type || first.value !== row.value,
    )
  )
    throw Error("All reports must be for the same IP address.");
  return reports;
}

export function ReportFiles({
  onStart,
  onLoad,
  resetKey,
}: {
  onStart: () => void;
  onLoad: (reports: ReturnType<typeof parseReport>[]) => void;
  resetKey: number;
}) {
  const generation = useRef(0);
  const [error, setError] = useState("");
  useLayoutEffect(() => {
    setError("");
    return () => {
      generation.current++;
    };
  }, [resetKey]);

  async function read(input: HTMLInputElement) {
    const files = input.files;
    if (!files?.length) return;
    onStart();
    const id = ++generation.current;
    const selected = files.length <= 3 ? Array.from(files) : [];
    input.value = "";
    setError("");
    if (!selected.length) return setError(countError);
    if (selected.some((file) => !/\.json$/i.test(file.name)))
      return setError("Choose files ending in .json.");
    if (selected.some((file) => file.size > maxBytes))
      return setError(sizeError);
    let texts: string[];
    try {
      texts = await Promise.all(selected.map((file) => file.text()));
    } catch {
      if (id === generation.current)
        setError("Could not read the selected files.");
      return;
    }
    if (id !== generation.current) return;
    let reports;
    try {
      reports = parseReportFiles(texts);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Invalid report.");
      return;
    }
    onLoad(reports);
  }
  return (
    <>
      <label>
        Open JSON reports · one per provider, 1 MB each
        <input
          type="file"
          accept=".json,application/json"
          multiple
          onChange={(event) => void read(event.currentTarget)}
        />
      </label>
      {error && <p role="alert">{error}</p>}
    </>
  );
}
