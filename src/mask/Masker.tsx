import { useEffect, useState } from "react";
import { Undo2, Redo2, Plus, FileText, VenetianMask, Eye } from "lucide-react";
import { Clip, Toggle } from "../ui";
import { Configuration } from "./Config";
import { Editors, type Focus } from "./Editors";
import { Relationships } from "./Relationships";
import { Modal, type Selection } from "./Dialogs";
import { Restore } from "./Restore";
import { useInvestigation } from "./session";
import { fresh } from "./types";
import { rebase } from "./mapping";
import { forAI } from "./context";
import "./mask.css";

function example() {
  const data = fresh();
  data.sample = true;
  data.config = {
    ...data.config,
    aliases: ["LAB", "Example Labs"],
    domains: ["lab.local"],
    subnets: ["10.10.10.0/24 = NET01"],
    owned: ["203.0.113.8"],
  };
  data.text = [
    "Example Labs · VPN investigation",
    "2026-01-14T08:30:21Z Firewall=LAB-FW01 SourceHostname=LAB-PC01 SourceIP=10.10.10.5 SourcePort=51521 TranslatedSourceIP=203.0.113.8 TranslatedSourcePort=40001 DestinationIP=192.0.2.4 DestinationPort=443 Protocol=TCP ConnectionID=987654",
    "2026-01-14T08:30:22Z Firewall=LAB-FW01 SourceHostname=LAB-PC02 SourceIP=10.10.10.8 SourcePort=51522 TranslatedSourceIP=203.0.113.8 TranslatedSourcePort=40002 DestinationIP=192.0.2.4 DestinationPort=443 Protocol=TCP ConnectionID=987655",
    "EventID=4624 Computer=LAB-PC01 AccountName=analyst AccountDomain=LAB",
    "powershell.exe Get-ClusterLog -Node LAB-DC01 -TimeSpan 4",
    "https://portal.lab.local/login?token=DEMO_ONLY",
  ].join("\n");
  return data;
}
function Decoded({ items }: { items: string[] }) {
  const [page, go] = useState(0),
    n = Math.min(page, items.length - 1);
  return (
    <details className="mxPanel">
      <summary>Sanitized decoded view · {items.length}</summary>
      <pre className="wrap">{items[n]}</pre>
      {items.length > 1 && (
        <div className="mxBar">
          <button onClick={() => go(n - 1)} disabled={!n}>
            Previous decoded value
          </button>
          {n + 1} / {items.length}
          <button onClick={() => go(n + 1)} disabled={n === items.length - 1}>
            Next decoded value
          </button>
        </div>
      )}
    </details>
  );
}
function Workspace({ active, reset }: { active: boolean; reset: () => void }) {
  const { data, change, undo, redo, report, maskNow, busy, error } =
    useInvestigation();
  const [focus, select] = useState<Focus>({}),
    [manual, choose] = useState<Selection>();
  const [include, toggle] = useState(true),
    [preview, show] = useState(false);
  useEffect(() => {
    if (!active) {
      show(false);
      choose(undefined);
    }
  }, [active]);
  const ready = report && !report.blocked.length ? report.text : "";
  const ai = forAI(ready, include && report ? report.context : "");
  function input(text: string) {
    select({});
    choose(undefined);
    change({ ...data, text, changes: rebase(data.changes, data.text, text) });
  }
  return (
    <div className="mx">
      <Configuration
        config={data.config}
        set={(config) => change({ ...data, config })}
      />
      <section className="mxWork">
        <div className="mxBar mxTools">
          <button className="primary" onClick={maskNow} disabled={!data.text}>
            <VenetianMask />
            Mask
          </button>
          <button
            onClick={() => change("undo")}
            disabled={!undo}
            aria-label="Undo"
            title="Undo"
          >
            <Undo2 />
          </button>
          <button
            onClick={() => change("redo")}
            disabled={!redo}
            aria-label="Redo"
            title="Redo"
          >
            <Redo2 />
          </button>
          <button
            onClick={() => input("")}
            disabled={!data.text}
            title="Clear the editors and retain this investigation"
          >
            Clear
          </button>
          <span className="grow" />
          <button
            onClick={() => {
              select({});
              change(example());
            }}
            title="Load sample data and configuration. Undo to return."
          >
            <FileText />
            Load Example
          </button>
          <button
            onClick={reset}
            title="Clear the text, mappings, settings, responses and history"
          >
            <Plus />
            New Investigation
          </button>
        </div>
        <Editors
          text={data.text}
          out={report?.text ?? ""}
          spans={report?.spans ?? []}
          set={input}
          focus={focus}
          select={select}
          manual={(start, end) => choose({ start, end })}
          busy={busy}
        />
        {error && <p role="alert">{error}</p>}
        {report?.rows.some((r) => r.kept > 0) && (
          <p className="mxRetained">
            Kept originals will appear in both copies. Review them in Mapping
            &amp; Relationships.
          </p>
        )}
        <div className="mxBar mxCopy">
          <Clip label="Copy for AI" data={ai} />
          <button disabled={!ai} onClick={() => show(true)}>
            <Eye />
            Preview
          </button>
          <Toggle label="Include context" value={include} set={toggle} />
          <span className="grow" />
          <Clip label="Copy Sanitized Text" data={ready} />
        </div>
      </section>
      <Relationships
        data={data}
        report={report}
        focus={focus}
        select={select}
        apply={(changes) => change({ ...data, changes })}
        manual={manual}
        cancel={() => choose(undefined)}
      />
      {!!report?.decoded.length && <Decoded items={report.decoded} />}
      <Restore
        key={data.sample ? "demo" : "investigation"}
        reverse={report?.reverse}
      />
      {preview && (
        <Modal title="Copy for AI preview" close={() => show(false)}>
          <pre className="wrap">{ai}</pre>
          <Clip label="Copy for AI" data={ai} />
        </Modal>
      )}
    </div>
  );
}

export function Masker(props: { active: boolean; reset: () => void }) {
  // Mount just once on first use. The parent remounts on either reset action.
  const [seen, visit] = useState(props.active);
  useEffect(() => {
    if (props.active) visit(true);
  }, [props.active]);
  return props.active || seen ? <Workspace {...props} /> : null;
}
