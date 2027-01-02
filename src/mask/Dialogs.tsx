import { useRef, useState, useEffect, type ReactNode } from "react";
import { X } from "lucide-react";
import type { Row, Edit, Data, Changes } from "./types";
import { revise } from "./mapping";
import { validLabel } from "./parse";
import type { Result } from "./session";
import { Input, Select } from "../ui";
export function Modal({
  title,
  children,
  close,
}: {
  title: string;
  children: ReactNode;
  close: () => void;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    ref.current?.showModal();
  }, []);
  return (
    <dialog ref={ref} className="mxDialog" aria-label={title} onClose={close}>
      <div className="mxBar">
        <h2>{title}</h2>
        <button aria-label="Close" onClick={close}>
          <X />
        </button>
      </div>
      {children}
    </dialog>
  );
}
export type Selection = { start: number; end: number; separate?: boolean };
export function EditMask({
  row,
  selection,
  report,
  data,
  close,
  apply,
}: {
  row?: Row;
  selection?: Selection;
  report: Result;
  data: Data;
  close: () => void;
  apply: (c: Changes) => void;
}) {
  const { changes } = data;
  const old = row ? (changes.edits.get(row.group) ?? {}) : {};
  const [label, name] = useState(old.label ?? "");
  const [kind, type] = useState(row?.kind ?? "CUSTOM");
  const [role, roleSet] = useState(old.role ?? "");
  const [owner, own] = useState(row?.ip?.owner || "UNKNOWN"),
    [side, setSide] = useState(row?.ip?.side || "");
  const [net, setNet] = useState(row?.ip?.net ?? "");
  const [all, every] = useState(false);
  const [error, err] = useState("");
  const submit = () => {
    const target = label.trim();
    if (
      (target && !validLabel(target)) ||
      !validLabel(kind) ||
      (role && !validLabel(role))
    )
      return err(
        "Use a short name starting with a letter, followed by letters, numbers, underscores or hyphens.",
      );
    if (
      target &&
      [...report.reverse.keys()].some(
        (k) => k.toLowerCase() === target.toLowerCase() && k !== row?.name,
      )
    )
      return err(
        "This label already exists. Select both rows and merge them instead.",
      );
    if (net && !/^[A-Z][A-Z0-9_]{0,31}$/.test(net))
      return err("Choose a short network identifier such as NET01.");
    if (selection) {
      const { start, end } = selection;
      const value = data.text.slice(start, end);
      if (!value.trim() || /[\n\r]/.test(value))
        return err("Select a value within one line.");
      if (
        report.spans.some(
          (s) =>
            s.end > start &&
            s.start < end &&
            report.text.slice(s.outStart, s.outEnd).includes("[REDACTED_"),
        )
      )
        return err("Credentials cannot be added to a reversible mapping.");
      if (all) {
        if (!target || /[=]>/.test(value))
          return err("Use a replacement label and a literal value.");
      }
      const manual = changes.manual.filter(
        (h) => h.start >= end || h.end <= start,
      );
      const identity = "manual:" + crypto.randomUUID();
      const starts = [start];
      if (all) {
        starts.length = 0;
        for (
          let pos = 0;
          (pos = data.text.indexOf(value, pos)) >= 0;
          pos += value.length
        )
          starts.push(pos);
      }
      for (const i of starts)
        manual.push({
          start: i,
          end: i + value.length,
          kind,
          priority: 99,
          identity,
          manual: target || undefined,
        });
      apply({ ...changes, manual });
    } else if (row) {
      const patch: Edit = {
        label: target || undefined,
        kind: kind === row.sourceKind ? undefined : kind,
        role: kind === "HOST" ? role || undefined : undefined,
        keep: false,
      };
      if (row.ip) {
        patch.ip = {};
        if (owner !== row.ip.owner) patch.ip.owner = owner;
        if (side !== row.ip.side) patch.ip.side = side;
        if (net !== row.ip.net) patch.ip.net = net;
        patch.ip = { ...old.ip, ...patch.ip };
      }
      const next = revise(changes, [row.group], patch);
      next.once = new Map(changes.once);
      row.spans.forEach((n) => next.once.delete(report.spans[n].start));
      apply(next);
    }
    close();
  };
  return (
    <Modal
      title={
        selection
          ? selection.separate
            ? "Separate occurrence"
            : "Mask selection"
          : "Edit mapping"
      }
      close={close}
    >
      {row && (
        <p>
          {row.originals.join(" · ")} → {row.name}
        </p>
      )}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        <Input
          label="Custom replacement (blank for automatic)"
          value={label}
          set={name}
        />
        {!row?.ip && (
          <label>
            Entity type
            <input
              list="mxKinds"
              value={kind}
              onChange={(e) => type(e.target.value.toUpperCase())}
            />
          </label>
        )}
        <datalist id="mxKinds">
          {[
            "HOST",
            "USER",
            "DOMAIN",
            "GROUP",
            "SERVICE_ACCOUNT",
            "PERSON",
            "CUSTOM",
            "SERVICE",
            "DOMAIN_SID",
            "USER_SID",
            "GROUP_SID",
            "COMPUTER_SID",
            "MACHINE_SID",
            "LOCAL_USER_SID",
            "LOCAL_GROUP_SID",
            "SERVICE_ACCOUNT_SID",
          ].map((v) => (
            <option key={v}>{v}</option>
          ))}
        </datalist>
        {kind === "HOST" && row && (
          <>
            <label>
              Confirmed asset role
              <input
                list="mxRoles"
                value={role}
                onChange={(e) => roleSet(e.target.value.toUpperCase())}
                placeholder="Generic host"
              />
            </label>
            <datalist id="mxRoles">
              {[
                "DC",
                "SQL",
                "WORKSTATION",
                "WEB",
                "FIREWALL",
                "FILESERVER",
                "PROXY",
                "BACKUP",
                "EXCHANGE",
                "SCCM",
                "VPN",
                "DNS",
                "DHCP",
                "SIEM",
              ].map((v) => (
                <option key={v}>{v}</option>
              ))}
            </datalist>
            {row.suggestion && (
              <button type="button" onClick={() => roleSet(row.suggestion!)}>
                Use suggested role · {row.suggestion}
              </button>
            )}
          </>
        )}
        {row?.ip && (
          <>
            <Select
              label="Ownership"
              value={owner}
              list={["UNKNOWN", "CLIENT_001", "THIRDPARTY"]}
              set={own}
            />
            <Select
              label="Network relationship"
              value={side}
              list={["", "INTERNAL", "EXTERNAL"]}
              set={setSide}
            />
            <label>
              Confirmed network
              <input
                value={net}
                list="mxNet"
                placeholder="NETUNKNOWN"
                onChange={(e) => setNet(e.target.value.toUpperCase())}
              />
            </label>
            <datalist id="mxNet">
              {[
                ...new Set(
                  report.rows.flatMap((r) => (r.ip?.net ? [r.ip.net] : [])),
                ),
              ].map((v) => (
                <option key={v}>{v}</option>
              ))}
            </datalist>
            <p>
              Assign the same label only to confirmed members. Leave blank if
              unknown.
            </p>
          </>
        )}
        {selection && !selection.separate && (
          <label className="toggle">
            <input
              type="checkbox"
              checked={all}
              onChange={(e) => every(e.target.checked)}
            />
            All exact occurrences in this text
          </label>
        )}
        {error && <p role="alert">{error}</p>}
        <div className="mxBar">
          <button className="primary" type="submit">
            Apply
          </button>
          <button type="button" onClick={close}>
            Cancel
          </button>
        </div>
      </form>
    </Modal>
  );
}
