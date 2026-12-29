import { useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  ArrowUpRight,
  PanelLeft,
  LayoutDashboard,
  Settings2,
  Info,
  ScanLine,
  SearchCode,
  Braces,
  Sun,
  Moon,
  Trash2,
  ChevronRight,
} from "lucide-react";
import { defaults, sessionDefaults, type Config } from "./config";
import { Settings } from "./settings";
import type { TeamData } from "./teamIntel";
import { Sweep } from "./Sweep";
import { Intel } from "./Intel";
import { Decoder } from "./Decoder";
import "@fontsource-variable/inter/index.css";
import "./style.css";
import "./chef.css";
const credit = "Made by Faisal.ALkherayef";
const logo = "./soc-toolkit.svg";
const pages = [
  {
    id: "dashboard",
    title: "Dashboard",
    icon: LayoutDashboard,
    description: "Choose a tool to start your investigation.",
  },
  {
    id: "intelligence",
    title: "IOC Intelligence",
    icon: SearchCode,
    description:
      "Check an IP, domain, URL, file hash or sender email and see the evidence behind its verdict.",
    tags: ["IP", "Domain", "URL", "Hash", "Email"],
    about: [
      "Check an IP, domain, URL, file hash or sender email. See why an indicator was flagged, then open Sources to compare reports. Look for related IPs, network owners, certificates, file names and signatures where available.",
      "For email, compare exact address reports with the domain’s reputation and spoofing protection. Stop Forum Spam receives a hash of the address. The Sefinek list is checked in your browser.",
      "Paste optional headers to review reported SPF, DKIM and DMARC results, reply addresses and routing. Headers and imported team history stay in this tab. A listing alone can’t tell you who sent the message.",
    ],
  },
  {
    id: "decoder",
    title: "CyberChef",
    icon: Braces,
    description:
      "Build a recipe to decode text, clean logs and extract indicators in your browser.",
    tags: ["Recipes", "Base64", "Hex"],
    about: [
      "Build a recipe to decode Base64, hex or URL text, clean logs and extract indicators. Reorder or pause steps to see how the output changes. Recipes run in your browser. Sending results to IOC Sweep Generator replaces its current input.",
    ],
  },
  {
    id: "sweep",
    title: "IOC Sweep Generator",
    icon: ScanLine,
    description:
      "Paste indicators or logs to build Splunk and Elastic searches.",
    tags: ["SPL", "KQL"],
    about: [
      "Paste indicators or logs, filter by type and split the results into batches. Generate Splunk SPL or Elastic KQL, then copy each query into your SIEM. Set the time there or add a range here. Splunk searches start with index=* and can include a results table with your choice of columns.",
    ],
  },
  {
    id: "settings",
    title: "Settings",
    icon: Settings2,
    description:
      "Choose IOC Intelligence sources for this session. Reloading restores the starting settings.",
  },
  {
    id: "about",
    title: "About",
    icon: Info,
    description:
      "A browser toolkit for security operations, incident response and threat hunting.",
  },
];
function ToolArt({ id }: { id: string }) {
  return (
    <svg
      aria-hidden="true"
      className="toolArt"
      viewBox="0 0 192 84"
      fill="none"
      stroke="currentColor"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      {id === "sweep" ? (
        <>
          <path d="M10 17h38m9 0h42m9 0h32M0 34h23m9 0h31m10 0h70m8 0h38M16 51h62m10 0h22m10 0h60M6 68h27m9 0h56m10 0h54" />
          <path className="trace" d="M109 5v74m-36-45h36M88 51h21" />
        </>
      ) : id === "intelligence" ? (
        <>
          <path d="M4 15h52l29 28h35l24-24h46M9 70h33l26-27h17l28-28h25M85 43l25 26h42l39-39M120 43h34l34 33" />
          <g className="trace">
            <circle cx="85" cy="43" r="7" />
            <circle cx="144" cy="19" r="4" />
            <circle cx="152" cy="69" r="4" />
          </g>
        </>
      ) : (
        <>
          <path d="M1 19h50l21 23h54l23 23h48M20 65h31l21-23H0m126 0 23-23h48M90 8v68m19-68v68" />
          <g className="trace">
            <rect x="80" y="24" width="39" height="36" rx="6" />
            <path d="m95 36-6 6 6 6m9-12 6 6-6 6" />
          </g>
        </>
      )}
    </svg>
  );
}
const route = () =>
  Math.max(
    0,
    pages.findIndex((x) => x.id === location.hash.slice(1)),
  );
function load() {
  try {
    return sessionDefaults(localStorage.getItem("soc.preferences"));
  } catch {
    return defaults;
  }
}
function App() {
  const sidebar = useRef<HTMLElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const [narrow, setNarrow] = useState(
    () => matchMedia("(max-width: 800px)").matches,
  );
  const [page, setPage] = useState(route),
    [small, collapse] = useState(false),
    [mobile, menu] = useState(false),
    [c, setC] = useState(load),
    [team, setTeam] = useState<TeamData>(),
    [seed, setSeed] = useState(""),
    [keys, setKeys] = useState([0, 0, 0, 0, 0, 0]);
  const p = pages[page],
    PageIcon = p.icon,
    light = c.theme === "Light";
  function dismissMenu() {
    menu(false);
    requestAnimationFrame(() =>
      trigger.current?.focus({ preventScroll: true }),
    );
  }
  useEffect(() => {
    const query = matchMedia("(max-width: 800px)");
    function resize() {
      setNarrow(query.matches);
      menu(false);
    }
    query.addEventListener("change", resize);
    return () => query.removeEventListener("change", resize);
  }, []);
  useEffect(() => {
    if (!mobile) return;
    sidebar.current?.querySelector<HTMLElement>("[aria-current]")?.focus();
    function constrain(e: KeyboardEvent) {
      if (e.key === "Escape") {
        dismissMenu();
        return;
      }
      if (e.key !== "Tab") return;
      const all = sidebar.current?.querySelectorAll<HTMLElement>("a,button");
      if (!all?.length) return;
      const first = all[0],
        last = all[all.length - 1];
      if (document.activeElement === (e.shiftKey ? first : last)) {
        e.preventDefault();
        (e.shiftKey ? last : first).focus();
      }
    }
    window.addEventListener("keydown", constrain);
    return () => window.removeEventListener("keydown", constrain);
  }, [mobile]);
  function patch(changes: Partial<Config>) {
    setC((prev) => ({ ...prev, ...changes }));
  }
  function reset(i: number) {
    setKeys((a) => a.map((v, j) => (j === i ? v + 1 : v)));
    if (pages[i].id === "sweep") setSeed("");
  }
  function send(v: string) {
    reset(3);
    setSeed(v);
    location.hash = "sweep";
  }
  function clear() {
    setTeam(undefined);
    setSeed("");
    setC((prev) => ({
      ...prev,
      siem: defaults.siem,
      count: defaults.count,
      table: false,
      columns: defaults.columns,
    }));
    setKeys((a) => a.map((v) => v + 1));
    menu(false);
    setMessage("Session cleared");
  }
  const [message, setMessage] = useState("");
  useEffect(() => {
    if (message) {
      const id = setTimeout(() => setMessage(""), 2200);
      return () => clearTimeout(id);
    }
  }, [message]);
  useEffect(() => {
    function change() {
      document
        .querySelectorAll<HTMLDialogElement>("dialog[open]")
        .forEach((d) => d.close());
      setPage(route());
      menu(false);
      window.scrollTo(0, 0);
      requestAnimationFrame(() => document.querySelector("h1")?.focus());
    }
    function key(e: KeyboardEvent) {
      if (e.altKey && !e.ctrlKey && !e.metaKey && /^[1-3]$/.test(e.key)) {
        e.preventDefault();
        location.hash = pages[+e.key].id;
        menu(false);
      }
    }
    window.addEventListener("hashchange", change);
    window.addEventListener("keydown", key);
    return () => {
      window.removeEventListener("hashchange", change);
      window.removeEventListener("keydown", key);
    };
  }, []);
  useEffect(() => {
    document.title = p.title + " · SOC Toolkit";
  }, [p]);
  function nav(i: number) {
    const item = pages[i],
      Icon = item.icon;
    return (
      <a
        key={i}
        href={"#" + item.id}
        data-tool={item.id}
        title={item.title}
        aria-label={item.title}
        aria-current={page === i ? "page" : undefined}
        onClick={() => {
          menu(false);
          if (i === page)
            requestAnimationFrame(() => document.querySelector("h1")?.focus());
        }}
      >
        <Icon />
        <span>{item.title}</span>
      </a>
    );
  }
  return (
    <div
      spellCheck={false}
      data-page={p.id}
      className={
        "app " +
        (light ? "light " : "") +
        (small ? "mini " : "") +
        (mobile ? "open" : "")
      }
    >
      <a
        className="skip"
        inert={mobile}
        href="#content"
        onClick={(e) => {
          e.preventDefault();
          document.querySelector("h1")?.focus();
        }}
      >
        Skip to content
      </a>
      {mobile && (
        <div className="shade" aria-hidden="true" onClick={dismissMenu} />
      )}
      <aside
        id="navigation"
        aria-label="Workspace navigation"
        ref={sidebar}
        role={mobile ? "dialog" : undefined}
        aria-modal={mobile || undefined}
      >
        {mobile && (
          <button
            className="drawer-close"
            aria-label="Close navigation"
            onClick={dismissMenu}
          >
            Close
          </button>
        )}
        <a
          href="#dashboard"
          className="brand"
          onClick={() => {
            menu(false);
            if (page === 0)
              requestAnimationFrame(() =>
                document.querySelector("h1")?.focus(),
              );
          }}
          aria-label="SOC Toolkit"
        >
          <img src={logo} width="42" height="42" alt="" />
          <span>
            SOC <b>Toolkit</b>
          </span>
        </a>
        <nav aria-label="Tools">
          {nav(0)}
          <small>Tools</small>
          {[1, 2, 3].map(nav)}
        </nav>
        <nav aria-label="Workspace" className="bottom">
          {[4, 5].map(nav)}
        </nav>
        <small className="authorCredit">{credit}</small>
      </aside>
      <div className="workspace" inert={mobile}>
        <header>
          <button
            ref={trigger}
            title="Toggle sidebar"
            aria-label="Toggle sidebar"
            aria-controls="navigation"
            aria-expanded={narrow ? mobile : !small}
            onClick={() => (narrow ? menu(!mobile) : collapse(!small))}
          >
            <PanelLeft />
          </button>
          <span className="crumb">Workspace</span>
          <ChevronRight className="crumb" />
          <strong>{p.title}</strong>
          <div className="grow" />
          <button
            title="Switch theme"
            aria-label="Switch theme"
            onClick={() => patch({ theme: light ? "Dark" : "Light" })}
          >
            {light ? <Moon /> : <Sun />}
          </button>
          <button
            onClick={clear}
            aria-label="Clear All"
            title="Clear all session data"
          >
            <Trash2 />
            <span>Clear All</span>
          </button>
        </header>
        <main id="content">
          <div className="heading">
            {page !== 0 && <PageIcon aria-hidden="true" />}
            <h1 tabIndex={-1}>{p.title}</h1>
            <p>{p.description}</p>
          </div>
          {page === 0 && (
            <div className="cards">
              {pages
                .slice(1, 4)
                .map(({ id, title, description, icon: Icon, tags }, i) => (
                  <a
                    className="tool"
                    data-tool={id}
                    href={"#" + id}
                    key={id}
                    aria-keyshortcuts={"Alt+" + (i + 1)}
                  >
                    <div className="art">
                      <Icon />
                      <ToolArt id={id} />
                    </div>
                    <h2>{title}</h2>
                    <p>{description}</p>
                    <div className="tags">
                      {tags?.map((tag) => (
                        <span key={tag}>{tag}</span>
                      ))}
                    </div>
                    <div className="toolFooter">
                      <span>
                        Open tool <ArrowUpRight />
                      </span>
                      <span>
                        <kbd>Alt</kbd> + <kbd>{i + 1}</kbd>
                      </span>
                    </div>
                  </a>
                ))}
            </div>
          )}
          <div hidden={page !== 1}>
            <Intel key={keys[1]} c={c} team={team} reset={() => reset(1)} />
          </div>
          <div hidden={page !== 2}>
            <Decoder key={keys[2]} send={send} reset={() => reset(2)} />
          </div>
          <div hidden={page !== 3}>
            <Sweep
              key={keys[3]}
              c={c}
              patch={patch}
              seed={seed}
              reset={() => reset(3)}
            />
          </div>
          {page === 4 && (
            <Settings
              key={keys[4]}
              c={c}
              patch={patch}
              team={team}
              setTeam={setTeam}
            />
          )}
          {page === 5 && (
            <section className="aboutTools">
              <div className="aboutBrand">
                <img src={logo} width="56" height="56" alt="" />
                <div>
                  <strong>SOC Toolkit</strong>
                  <p>{credit}</p>
                </div>
              </div>
              {pages.slice(1, 4).map(({ id, title, about, icon: Icon }) => (
                <div key={id} data-tool={id}>
                  <h2>
                    <a href={"#" + id}>
                      <Icon aria-hidden />
                      {title}
                      <ArrowUpRight aria-hidden />
                    </a>
                  </h2>
                  {about?.map((paragraph) => (
                    <p key={paragraph}>{paragraph}</p>
                  ))}
                  {id === "intelligence" && (
                    <p>
                      <a href="#settings">Choose lookup sources</a> or load team
                      history for this session.
                    </p>
                  )}
                </div>
              ))}
            </section>
          )}
        </main>
      </div>
      {message && (
        <div className="toast" role="status">
          {message}
        </div>
      )}
    </div>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
