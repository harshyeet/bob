// Report interactions. Also inlined into downloaded reports, so no dependencies.
(function () {
  const root = document.documentElement;
  try { const t = localStorage.getItem("bob-theme"); if (t) root.dataset.theme = t; } catch (e) {}
  for (const b of document.querySelectorAll("[data-theme-toggle]")) {
    b.addEventListener("click", () => {
      const dark = root.dataset.theme ? root.dataset.theme === "dark"
        : matchMedia("(prefers-color-scheme: dark)").matches;
      root.dataset.theme = dark ? "light" : "dark";
      try { localStorage.setItem("bob-theme", root.dataset.theme); } catch (e) {}
    });
  }

  // severity filter chips
  const chips = document.querySelectorAll("[data-filter]");
  for (const chip of chips) {
    chip.addEventListener("click", () => {
      for (const c of chips) c.setAttribute("aria-pressed", String(c === chip));
      const sev = chip.dataset.filter;
      for (const f of document.querySelectorAll(".finding")) {
        f.classList.toggle("hidden", sev !== "all" && f.dataset.sev !== sev);
      }
    });
  }

  const expand = document.querySelector("[data-expand]");
  if (expand) {
    expand.addEventListener("click", () => {
      const all = [...document.querySelectorAll(".finding")];
      const open = !all.every(f => f.open);
      for (const f of all) f.open = open;
      expand.textContent = open ? "Collapse all" : "Expand all";
    });
  }

  // "Fix these first" cards open the finding they point at
  for (const a of document.querySelectorAll("[data-open]")) {
    a.addEventListener("click", () => {
      const el = document.getElementById(a.dataset.open);
      if (el) el.open = true;
    });
  }
  if (location.hash.startsWith("#f-")) {
    const el = document.querySelector(location.hash);
    if (el) el.open = true;
  }

  // print every finding expanded
  window.addEventListener("beforeprint", () => {
    for (const d of document.querySelectorAll("details")) { d.dataset.wasOpen = d.open; d.open = true; }
  });
  window.addEventListener("afterprint", () => {
    for (const d of document.querySelectorAll("details")) d.open = d.dataset.wasOpen === "true";
  });
  for (const b of document.querySelectorAll("[data-print]")) b.addEventListener("click", () => window.print());
})();
