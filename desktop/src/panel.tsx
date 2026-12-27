/**
 * The tray panel's page: draws what the vault window published (panel-host.ts) and passes clicks to the shell
 * (src-tauri/src/panel.rs). It loads no vault code, holds no key and may call only the shell's panel commands.
 */
import "@fontsource/ibm-plex-sans/latin-400.css";
import "@fontsource/ibm-plex-sans/latin-ext-400.css";
import "@fontsource/ibm-plex-sans/latin-500.css";
import "@fontsource/ibm-plex-sans/latin-ext-500.css";
import "@fontsource/ibm-plex-sans/latin-600.css";
import "@fontsource/ibm-plex-sans/latin-ext-600.css";
import "@web/styles/app.css";
import "./panel.css";

import { flushSync } from "react-dom";
import { createRoot } from "react-dom/client";
import { Channel, invoke } from "@tauri-apps/api/core";
import { Icon, type IconName } from "@web/components/Icon";
import { LogoMark } from "@web/components/Logo";
import { applyTheme } from "@web/lib/prefs";
import type { PanelItem, PanelState } from "@web/lib/desktop-panel";
import type { PanelView } from "./panel-host";

const act = (what: string, id?: string) => void invoke("panel_do", { what, id }).catch(() => {});

const CARDS: Record<Exclude<PanelState, "open">, { icon: IconName; title: string; sub: string; button?: string }> = {
  starting: { icon: "lock", title: "Starting…", sub: "One moment" },
  opening: { icon: "lock", title: "Opening your vault…", sub: "One moment" },
  unreachable: { icon: "globe", title: "Can't reach your server", sub: "Open PassAuth to try again", button: "Open" },
  out: { icon: "person", title: "Signed out", sub: "Sign in to open your vault", button: "Sign in" },
  locked: { icon: "lock", title: "Vault locked", sub: "Unlock it to see your items", button: "Unlock" },
  "two-step": { icon: "shield", title: "Two-step login needed", sub: "Your server asks for it", button: "Continue" },
};

function StateCard({ view }: { view: PanelView }) {
  if (view.state === "open")
    return (
      <section className="pn-card">
        <span className="pn-dot ok">
          <Icon name="check" size={20} />
        </span>
        <span className="pn-text">
          <span className="pn-title">Vault unlocked</span>
          <span className="pn-sub">{view.open?.host}</span>
        </span>
      </section>
    );
  const card = CARDS[view.state];
  return (
    <section className="pn-card">
      <span className="pn-dot">
        <Icon name={card.icon} size={20} />
      </span>
      <span className="pn-text">
        <span className="pn-title">{card.title}</span>
        <span className="pn-sub">{card.sub}</span>
      </span>
      {view.lockable && (
        <button type="button" className="pn-square" title="Lock" aria-label="Lock" onClick={() => act("lock")}>
          <Icon name="lock" size={20} />
        </button>
      )}
      {card.button && (
        <button type="button" className="pn-soft" onClick={() => act("open")}>
          {card.button}
        </button>
      )}
    </section>
  );
}

function Row({ item, copied }: { item: PanelItem; copied: boolean }) {
  return (
    <li className="pn-row">
      <button type="button" className="pn-item" onClick={() => act("item", item.id)}>
        <span className="pn-tile" aria-hidden="true">
          {[...item.name.trim()][0]?.toUpperCase()}
        </span>
        <span className="pn-text">
          <span className="pn-title">{item.name}</span>
          <span className="pn-sub">{item.sub}</span>
        </span>
      </button>
      {item.password && (
        <button type="button" className={copied ? "pn-square pn-done" : "pn-square"} title="Copy password" aria-label={`Copy password of ${item.name}`} onClick={() => act("copy", item.id)}>
          <Icon name={copied ? "check" : "copy"} size={20} />
        </button>
      )}
    </li>
  );
}

const ACTIONS: [string, IconName, string][] = [
  ["find", "search", "Search"],
  ["new-item", "plus", "New item"],
  ["generator", "dice", "Generator"],
  ["lock", "lock", "Lock"],
];

function Panel({ view }: { view: PanelView }) {
  const { open, note } = view;
  return (
    <main aria-label="PassAuth">
      <header className="pn-head">
        <span className="pn-brand">
          <LogoMark size={26} title="" />
          PassAuth
        </span>
        <button type="button" className="pn-square" title="Settings" aria-label="Settings" onClick={() => act("settings")}>
          <Icon name="settings" size={20} />
        </button>
        {open && (
          <button type="button" className="pn-account" title="Account" aria-label="Account" onClick={() => act("account")}>
            {open.initials}
          </button>
        )}
      </header>
      <StateCard view={view} />
      {open && (
        <>
          <section className="pn-list">
            <h2>Favorites</h2>
            {open.items.length ? (
              <ul>
                {open.items.map((item) => (
                  <Row key={item.id} item={item} copied={note?.item === item.id} />
                ))}
              </ul>
            ) : (
              <p className="pn-none">No favorites yet. Open an item and select the star to see it here.</p>
            )}
            {open.more && (
              <button type="button" className="pn-link" onClick={() => act("favorites")}>
                Show all favorites
              </button>
            )}
          </section>
          <nav className="pn-actions" aria-label="Actions">
            {ACTIONS.map(([what, icon, label]) => (
              <button key={what} type="button" onClick={() => act(what)}>
                <Icon name={icon} size={20} />
                {label}
              </button>
            ))}
          </nav>
        </>
      )}
      <div className="pn-note">
        {view.update && !note && <Icon name="download" size={20} />}
        <span role="status" className={view.update && !note ? "pn-ready" : undefined}>
          {note?.text ?? (view.update ? "An update is ready" : "App updates")}
        </span>
        {!note && (
          <button type="button" className="pn-link" onClick={() => act(view.update ? "restart" : "check")}>
            {view.update ? "Restart to update" : "Check for updates"}
          </button>
        )}
      </div>
      <footer className="pn-foot">
        <button type="button" className="pn-open" onClick={() => act("open")}>
          Open PassAuth
        </button>
        <button type="button" className="pn-quit" onClick={() => act("quit")}>
          Quit PassAuth
        </button>
      </footer>
    </main>
  );
}

if (navigator.platform.startsWith("Linux")) document.documentElement.classList.add("linux");

const element = document.getElementById("panel")!;
const root = createRoot(element);
// The text is measured right only in its own font, which a page that is still hidden doesn't load by itself.
const fonts = Promise.all([400, 500, 600].map((w) => document.fonts.load(`${w} 14px "IBM Plex Sans"`))).catch(() => {});

let shownAt = performance.now();
/** How long after that a click may be the second one of a double click (ms): the system's own time, at least this. */
let secondClick = 500;
let running = false;
let again = false;

/** Draw the newest model, then tell the shell its number and the height: only then a waiting panel is shown. */
async function load() {
  again = true;
  if (running) return;
  running = true;
  try {
    while (again) {
      again = false;
      const { rev, model } = await invoke<{ rev: number; model: Partial<PanelView> & Pick<PanelView, "state"> }>("panel_model");
      applyTheme();
      flushSync(() => root.render(<Panel view={{ lockable: false, update: false, note: null, ...model }} />));
      await fonts;
      const shown = await invoke<number | null>("panel_ready", { rev, height: element.scrollHeight });
      if (shown !== null) {
        shownAt = performance.now();
        secondClick = Math.max(500, shown);
        (document.activeElement as HTMLElement | null)?.blur();
      }
    }
  } catch (e) {
    console.error(e);
  } finally {
    running = false;
  }
}

// Right after it opened, a click here is the second one of a double click on the icon (the panel may cover it): the
// shell opens the window, and no button under the pointer may take it (Copy password, Lock, Quit).
// It is on the screen a moment before the shell's answer above.
window.addEventListener("focus", () => (shownAt = performance.now()));
const second = (e: MouseEvent) => {
  if (performance.now() - shownAt > secondClick) return false;
  e.stopPropagation();
  e.preventDefault();
  act("second");
  return true;
};
// detail 0: the keyboard.
document.addEventListener("click", (e) => void (e.detail !== 0 && second(e)), true);
// The right button too; and the web view's own menu has nothing for this page.
document.addEventListener("contextmenu", (e) => void (second(e) || (import.meta.env.DEV ? 0 : e.preventDefault())), true);
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") act("hide");
});

const news = new Channel<null>();
news.onmessage = () => void load();
void invoke("panel_watch", { page: news }).then(load);
