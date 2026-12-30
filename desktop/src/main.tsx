import "@fontsource/ibm-plex-sans/latin-400.css";
import "@fontsource/ibm-plex-sans/latin-ext-400.css";
import "@fontsource/ibm-plex-sans/latin-500.css";
import "@fontsource/ibm-plex-sans/latin-ext-500.css";
import "@fontsource/ibm-plex-sans/latin-600.css";
import "@fontsource/ibm-plex-sans/latin-ext-600.css";
import "@fontsource/ibm-plex-mono/latin-400.css";
import "@fontsource/ibm-plex-mono/latin-ext-400.css";
import "@fontsource/ibm-plex-mono/latin-500.css";
import "@fontsource/ibm-plex-mono/latin-ext-500.css";
import "@web/styles/app.css";
import "./desktop.css";

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { getCurrentWindow } from "@tauri-apps/api/window";
import init from "@web/wasm/passauth_core";
import { applyTheme, markScrollbars, onThemeChange } from "@web/lib/prefs";
import { registerDesktop } from "@web/lib/platform";
import { installOtpLinks } from "./AddCode";
import { installKeyPageLinks } from "./keylink";
import { Root } from "./Root";
import { hooks } from "./hooks";
import { installBridge } from "./bridge";
import { installClosing } from "./closing";
import { installKeys } from "./keys";
import { installBackgroundSync } from "./app";
import { installAutofillHandoff } from "./handoff";
import { installPanelHost } from "./panel-host";
import { installVaultTimeout } from "./timeout";
import { installUpdateChecks } from "./updater";

// Title bar and native dialogs follow the vault's theme setting.
onThemeChange((theme) => void getCurrentWindow().setTheme(theme === "system" ? null : theme));
applyTheme();
markScrollbars();
registerDesktop(await hooks());
installBridge();
installClosing();
installKeys();
installVaultTimeout();
installBackgroundSync();
installAutofillHandoff();
installUpdateChecks();
installPanelHost();

const root = document.getElementById("root")!;
try {
  await init();
  // Parsing a link needs the wasm module.
  void installOtpLinks().catch((e) => console.error(e));
  void installKeyPageLinks().catch((e) => console.error(e));
  createRoot(root).render(
    <StrictMode>
      <Root />
    </StrictMode>,
  );
} catch (e) {
  console.error(e);
  root.innerHTML = `<main class="auth"><div class="auth-card"><div class="auth-head"><h1>PassAuth couldn't start</h1></div>
    <div class="auth-panel stack" role="alert"><p>The encryption module didn't load. Reinstall the app, then try again.</p></div></div></main>`;
}
