// Light or dark: follows the device until the visitor picks one. The choice stays on this device.
(() => {
  const root = document.documentElement, button = document.querySelector(".theme");
  const device = matchMedia("(prefers-color-scheme: dark)");
  const metas = document.querySelectorAll('meta[name="theme-color"]');
  const colours = { light: "#eaf1fc", dark: "#090e1c" };
  const now = () => root.dataset.theme || (device.matches ? "dark" : "light");
  const sync = () => {
    button.setAttribute("aria-label", now() === "dark" ? "Switch to light mode" : "Switch to dark mode");
    metas[0].content = colours[root.dataset.theme || "light"];
    metas[1].content = colours[root.dataset.theme || "dark"];
  };
  button.addEventListener("click", () => {
    const next = now() === "dark" ? "light" : "dark";
    const apply = () => {
      // Picking what the device already uses means: follow the device again.
      const follow = next === (device.matches ? "dark" : "light");
      if (follow) delete root.dataset.theme; else root.dataset.theme = next;
      try { if (follow) localStorage.removeItem("passauth-theme"); else localStorage.setItem("passauth-theme", next); } catch { /* storage is off */ }
      sync();
    };
    if (document.startViewTransition) document.startViewTransition(apply); else apply();
  });
  device.addEventListener("change", sync);
  sync();
})();
