import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { About, ABOUT_LINKS, ABOUT_TEXTS, AboutTextView } from "./About";

describe("About", () => {
  it("web vault: server version, changelog, links in a new tab, no Rate row, only the copyright line at the end", () => {
    const html = renderToStaticMarkup(<About version="0.20.2" whatsNewUrl={ABOUT_LINKS.changelog} />);
    expect(html).toContain("Version 0.20.2");
    expect(html).toContain("Developed by Fahed Alhammadi");
    expect(html).toContain(`href="${ABOUT_LINKS.changelog}"`);
    expect(html).toContain('target="_blank"');
    expect(html).not.toContain("Rate PassAuth");
    expect(html).toContain("© 2026 Fahed Alhammadi");
    expect(html).not.toContain("All rights reserved");
    expect(html).not.toContain("MIT License");
    for (const url of [ABOUT_LINKS.help, ABOUT_LINKS.feedback, ABOUT_LINKS.website, ABOUT_LINKS.source, ABOUT_LINKS.privacy]) expect(html).toContain(url);
    // The website row shows its label, never the address.
    expect(html.replace(/href="[^"]*"/g, "")).not.toContain("github.io");
  });

  it("leaves the capsule and the optional rows out when they aren't known", () => {
    const html = renderToStaticMarkup(<About version={null} />);
    expect(html).not.toContain("Version");
    expect(html).not.toContain("What's new");
    expect(html).not.toContain("Rate PassAuth");
  });

  it("opens links through the app when it can (no anchors), and shows Rate where a listing is live", () => {
    const html = renderToStaticMarkup(<About version="0.19.0" rateUrl="https://addons.mozilla.org/firefox/addon/passauth/" openUrl={() => {}} />);
    expect(html).toContain("Rate PassAuth");
    expect(html).not.toContain("<a ");
  });

  it("bundles the repo's license texts in full", () => {
    expect(ABOUT_TEXTS.license.text).toContain("MIT License");
    expect(ABOUT_TEXTS.license.text).toContain("Fahed Alhammadi");
    expect(ABOUT_TEXTS.notices.text).toContain("EFF Large Wordlist");
    expect(renderToStaticMarkup(<AboutTextView text="license" />)).toContain("Permission is hereby granted");
  });

  it("desktop release notes are the release for this version", () => {
    expect(ABOUT_LINKS.desktopRelease("0.17.3")).toBe("https://github.com/Fahed-Alhammadi/PassAuth/releases/tag/v0.17.3");
  });
});
