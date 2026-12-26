import { useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  ArrowUpRight,
  ShieldCheck,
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
  Keyboard,
  Command,
} from "lucide-react";
import { defaults, validate, type Config } from "./config";
import { Settings } from "./settings";
import { Sweep } from "./Sweep";
import { Intel } from "./Intel";
import { Decoder } from "./Decoder";
import "@fontsource-variable/inter/index.css";
import "./style.css";
const pages = [
  {
    id: "dashboard",
    title: "Dashboard",
    icon: LayoutDashboard,
    description: "Choose a tool to start your investigation.",
  },
  {
    id: "sweep",
    title: "IOC Sweep Generator",
    icon: ScanLine,
    description:
      "Extract indicators from logs and build batched searches for Splunk and Elastic.",
    tags: ["SPL", "KQL"],
  },
  {
    id: "intelligence",
    title: "IOC Intelligence",
    icon: SearchCode,
    description:
      "Inspect an indicator and check available DNS, registration and network records.",
    tags: ["IP", "Domain", "URL", "Hash"],
  },
  {
    id: "decoder",
    title: "Base64 Decoder",
    icon: Braces,
    description:
      "Decode encoded commands, clean text and extract indicators for a sweep.",
    tags: ["Base64", "Hex", "UTF-16"],
  },
  {
    id: "settings",
    title: "Settings",
    icon: Settings2,
    description: "Configure search defaults, data sources and appearance.",
  },
  {
    id: "about",
    title: "About",
    icon: Info,
    description:
      "A browser toolkit for security operations, incident response and threat hunting.",
  },
];
const route = () =>
  Math.max(
    0,
    pages.findIndex((x) => x.id === location.hash.slice(1)),
  );
function load() {
  try {
    return validate(localStorage.getItem("soc.preferences") || "{}");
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
    [token, setToken] = useState(""),
    [seed, setSeed] = useState(""),
    [keys, setKeys] = useState([0, 0, 0, 0, 0, 0]);
  const p = pages[page],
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
    if (i === 1) setSeed("");
    if (i === 2) setToken("");
  }
  function send(v: string) {
    reset(1);
    setSeed(v);
    location.hash = "sweep";
  }
  function clear() {
    setToken("");
    setSeed("");
    setC(load());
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
          <ShieldCheck />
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
            <h1 tabIndex={-1}>{p.title}</h1>
            <p>{p.description}</p>
          </div>
          {page === 0 && (
            <>
              <div className="cards">
                {pages
                  .slice(1, 4)
                  .map(({ id, title, description, icon: Icon, tags }, i) => (
                    <a className={"tool t" + i} href={"#" + id} key={id}>
                      <div className="art">
                        <Icon />
                        <ArrowUpRight />
                      </div>
                      <h2>{title}</h2>
                      <p>{description}</p>
                      <div className="tags">
                        {tags?.map((tag) => (
                          <span key={tag}>{tag}</span>
                        ))}
                      </div>
                    </a>
                  ))}
              </div>
              <section className="shortcuts">
                <h2>
                  <Keyboard /> Keyboard shortcuts
                </h2>
                {pages.slice(1, 4).map((x, i) => (
                  <a key={i} href={"#" + x.id}>
                    <x.icon />
                    {x.title}
                    <div className="grow" />
                    <kbd>Alt</kbd> + <kbd>{i + 1}</kbd>
                  </a>
                ))}
              </section>
            </>
          )}
          <div hidden={page !== 1}>
            <Sweep
              key={keys[1]}
              c={c}
              patch={patch}
              seed={seed}
              reset={() => reset(1)}
            />
          </div>
          <div hidden={page !== 2}>
            <Intel
              key={keys[2]}
              c={c}
              token={token}
              send={send}
              reset={() => reset(2)}
            />
          </div>
          <div hidden={page !== 3}>
            <Decoder key={keys[3]} c={c} send={send} reset={() => reset(3)} />
          </div>
          {page === 4 && (
            <Settings
              key={keys[4]}
              c={c}
              patch={patch}
              token={token}
              setToken={setToken}
              clear={clear}
            />
          )}
          {page === 5 && (
            <section>
              <h2>
                <Command /> Investigation workflow
              </h2>
              <p>
                Start with a log or an encoded command. Review extracted values
                and exclusions before generating a sweep. Sending an indicator
                to Sweep replaces the current sweep input.
              </p>
              <h3>Search scope</h3>
              <p>
                Paste each generated query into its matching SIEM. Confirm the
                index, time picker, field types and mappings before running a
                search. General matches can include unrelated events.
              </p>
              <h3>Evidence</h3>
              <p>
                Provider reports reflect their own coverage and collection
                dates. A missing report or zero detections cannot establish
                safety. Registration records identify registry contacts, who may
                differ from the operator or hosting provider.
              </p>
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
