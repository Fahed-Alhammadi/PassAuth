import { type ReactNode, useEffect, useRef, useState } from "react";
// The repo-root files, bundled so the texts are readable offline (the server's Docker image copies both next to web/).
import LICENSE_TEXT from "../../../LICENSE?raw";
import NOTICES_TEXT from "../../../THIRD_PARTY_NOTICES.txt?raw";
import "../styles/about.css";
import { LogoMark } from "./Logo";
import { Icon, type IconName, toast } from "./ui";

/** Where About's links go: the same in every app. */
export const ABOUT_LINKS = {
  help: "https://fahed-alhammadi.github.io/PassAuth/support.html",
  feedback: "https://github.com/Fahed-Alhammadi/PassAuth/issues",
  website: "https://fahed-alhammadi.github.io/PassAuth/",
  source: "https://github.com/Fahed-Alhammadi/PassAuth",
  privacy: "https://fahed-alhammadi.github.io/PassAuth/privacy.html",
  changelog: "https://github.com/Fahed-Alhammadi/PassAuth/blob/main/CHANGELOG.md",
  desktopRelease: (version: string) => `https://github.com/Fahed-Alhammadi/PassAuth/releases/tag/v${encodeURIComponent(version)}`,
} as const;

/** The bundled texts that About opens in the app. */
export type AboutText = "license" | "notices";
export const ABOUT_TEXTS: Record<AboutText, { title: string; text: string }> = {
  license: { title: "Software license", text: LICENSE_TEXT },
  notices: { title: "Third-party licenses", text: NOTICES_TEXT },
};

export interface AboutProps {
  /** The app's version (no build number), or null when it isn't known: the capsule is left out then. */
  version: string | null;
  /** The store listing's review page, only where one is live. */
  rateUrl?: string;
  /** Release notes or the changelog, in the browser; no row without one. */
  whatsNewUrl?: string;
  /** Opens a web address in the browser (desktop, extension). Without it the rows are plain links in a new tab. */
  openUrl?: (url: string) => void;
  /** Says something to the user (the extension's live note); the web vault's toast by default. */
  notify?: (text: string) => void;
  /**
   * Shows a license text as its own page (the extension's routes). Without it About swaps itself for the text and
   * offers its own way back.
   */
  onOpenText?: (text: AboutText) => void;
}

/** About PassAuth: the brand panel, then Support, Project and Legal, then the copyright line. Nothing about the account. */
export function About({ version, rateUrl, whatsNewUrl, openUrl, notify = toast, onOpenText }: AboutProps) {
  const [shown, setShown] = useState<AboutText | null>(null);
  const opener = useRef<AboutText | null>(null);
  const backRef = useRef<HTMLButtonElement>(null);
  const rows = useRef<HTMLDivElement>(null);

  // Focus follows the swap: the way back when a text opens, the row it came from when it closes.
  useEffect(() => {
    if (shown) backRef.current?.focus();
    else if (opener.current) rows.current?.querySelector<HTMLElement>(`[data-text="${opener.current}"]`)?.focus();
  }, [shown]);

  const openText = (t: AboutText) => {
    opener.current = t;
    if (onOpenText) onOpenText(t);
    else setShown(t);
  };

  async function copyVersion(v: string) {
    try {
      await navigator.clipboard.writeText(v);
      notify("Version copied");
    } catch {
      notify(`Couldn't copy. The version is ${v}.`);
    }
  }

  if (shown) {
    return (
      <div className="about">
        <button ref={backRef} type="button" className="btn btn-ghost about-back" onClick={() => setShown(null)}>
          <Icon name="back" /> About PassAuth
        </button>
        <AboutTextView text={shown} />
      </div>
    );
  }

  const link = (icon: IconName, title: string, url: string) => <LinkRow key={title} icon={icon} title={title} url={url} openUrl={openUrl} />;
  return (
    <div className="about" ref={rows}>
      <div className="about-panel">
        <span className="about-motif" aria-hidden="true">
          <LogoMark size={240} title="" />
        </span>
        <span className="about-tile" aria-hidden="true">
          <LogoMark size={46} title="" />
        </span>
        <h3 className="about-name">PassAuth</h3>
        {version && (
          <button type="button" className="about-version" onClick={() => void copyVersion(version)} title="Copy the version">
            <span>Version {version}</span>
            <span className="sr-only">. Copy</span>
          </button>
        )}
        <p className="about-dev">Developed by Fahed Alhammadi</p>
      </div>

      <AboutSection title="Support">
        {link("lifebuoy", "Help and documentation", ABOUT_LINKS.help)}
        {link("chat", "Send feedback", ABOUT_LINKS.feedback)}
        {rateUrl && link("star", "Rate PassAuth", rateUrl)}
      </AboutSection>

      <AboutSection title="Project">
        {link("globe", "Official website", ABOUT_LINKS.website)}
        {link("code", "Source code", ABOUT_LINKS.source)}
        {whatsNewUrl && link("sparkles", "What's new", whatsNewUrl)}
      </AboutSection>

      <AboutSection title="Legal">
        {link("shield", "Privacy policy", ABOUT_LINKS.privacy)}
        <button type="button" className="choice about-row" data-text="license" onClick={() => openText("license")}>
          <RowStart icon="scale" title="Software license" />
          <span className="choice-trail" aria-hidden="true">
            MIT
            <span className="about-chevron">
              <Icon name="chevron" size={16} />
            </span>
          </span>
          <span className="sr-only">, MIT</span>
        </button>
        <button type="button" className="choice about-row" data-text="notices" onClick={() => openText("notices")}>
          <RowStart icon="puzzle" title="Third-party licenses" />
          <span className="choice-trail about-chevron" aria-hidden="true">
            <Icon name="chevron" size={16} />
          </span>
        </button>
      </AboutSection>

      <p className="about-footer">© 2026 Fahed Alhammadi</p>
    </div>
  );
}

/** One bundled text in full, as it is in the repository. */
export function AboutTextView({ text }: { text: AboutText }) {
  const { title, text: body } = ABOUT_TEXTS[text];
  return (
    <section className="about-text" aria-label={title}>
      <h3 className="about-text-title">{title}</h3>
      <pre>{body.trim()}</pre>
    </section>
  );
}

function AboutSection({ title, children }: { title: string; children: ReactNode }) {
  const id = `about-${title.toLowerCase()}`;
  return (
    <section className="about-section" aria-labelledby={id}>
      <h3 id={id} className="about-section-title">
        {title}
      </h3>
      <div className="choices about-rows">{children}</div>
    </section>
  );
}

function RowStart({ icon, title }: { icon: IconName; title: string }) {
  return (
    <>
      <span className="about-icon" aria-hidden="true">
        <Icon name={icon} size={20} />
      </span>
      <span className="choice-text">
        <span className="choice-title">{title}</span>
      </span>
    </>
  );
}

/** A row that leaves the app for the browser: ↗ at the end. */
function LinkRow({ icon, title, url, openUrl }: { icon: IconName; title: string; url: string; openUrl?: (url: string) => void }) {
  const inner = (
    <>
      <RowStart icon={icon} title={title} />
      <span className="choice-trail about-out" aria-hidden="true">
        <Icon name="upRight" size={16} />
      </span>
      <span className="sr-only">, opens in your browser</span>
    </>
  );
  if (openUrl) {
    return (
      <button type="button" className="choice about-row" onClick={() => openUrl(url)}>
        {inner}
      </button>
    );
  }
  return (
    <a className="choice about-row" href={url} target="_blank" rel="noopener noreferrer">
      {inner}
    </a>
  );
}
