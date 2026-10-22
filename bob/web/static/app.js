// App-only interactions: copy buttons, confirmations, live scan progress.
(function () {
  const s = document.createElement("script");
  s.src = "/static/report.js";
  document.head.appendChild(s);

  for (const btn of document.querySelectorAll("[data-copy]")) {
    btn.addEventListener("click", async () => {
      const src = btn.previousElementSibling;
      try {
        await navigator.clipboard.writeText(src.textContent.trim());
        btn.textContent = "Copied";
      } catch (e) {
        const r = document.createRange(); r.selectNodeContents(src);
        getSelection().removeAllRanges(); getSelection().addRange(r);
        btn.textContent = "Press Ctrl+C";
      }
      setTimeout(() => (btn.textContent = "Copy"), 1600);
    });
  }

  for (const form of document.querySelectorAll("form[data-confirm]")) {
    form.addEventListener("submit", e => { if (!confirm(form.dataset.confirm)) e.preventDefault(); });
  }

  const box = document.getElementById("progress");
  if (!box) return;
  const id = box.dataset.scan;
  const log = document.getElementById("log");
  const live = document.getElementById("live");
  const bar = document.getElementById("bar");
  const message = document.getElementById("message");
  const scene = document.querySelector(".scene");
  const order = ["verify", "crawl", "checks", "done"];
  let checksTotal = 0, checksDone = 0;

  function line(text) {
    const d = document.createElement("div");
    d.textContent = text;
    log.appendChild(d);
    if (log.children.length > 400) log.firstChild.remove();
    log.scrollTop = log.scrollHeight;
  }
  function stage(name) {
    const i = order.indexOf(name);
    if (name === "done") scene.classList.remove("scanning");
    for (const el of document.querySelectorAll("[data-step]")) {
      const j = order.indexOf(el.dataset.step);
      el.classList.toggle("done", j < i);
      el.classList.toggle("on", j === i);
    }
    bar.style.width = [5, 20, 45, 100][i] + "%";
  }

  const es = new EventSource(`/scans/${id}/events`);
  es.addEventListener("stage", e => {
    const d = JSON.parse(e.data); stage(d.stage); message.textContent = d.message; line("▸ " + d.message);
  });
  es.addEventListener("page", e => {
    const d = JSON.parse(e.data); line(`${d.status}  ${d.url}`);
    message.textContent = `Crawled ${d.n} pages…`;
  });
  es.addEventListener("check", e => {
    const d = JSON.parse(e.data);
    if (d.state === "running") { checksTotal++; message.textContent = `Running: ${d.name}`; line(`… ${d.name}`); }
    else {
      checksDone++;
      bar.style.width = Math.min(95, 45 + checksDone * 3) + "%";
      line(d.state === "error" ? `✗ ${d.name}: ${d.message}` : `✓ ${d.name} (${d.found} found)`);
    }
  });
  const seen = new Set();
  es.addEventListener("finding", e => {
    const d = JSON.parse(e.data);
    // one row per problem and place; the report merges repeats the same way
    const key = `${d.severity}|${d.title}|${d.url}`;
    if (seen.has(key)) return;
    seen.add(key);
    const none = document.getElementById("none-yet"); if (none) none.remove();
    const row = document.createElement("div"); row.className = "row";
    const main = document.createElement("span"); main.className = "row-main";
    const title = document.createElement("strong"); title.textContent = d.title;
    const where = document.createElement("span"); where.textContent = d.url;
    main.append(title, where);
    const sev = document.createElement("span"); sev.className = `sevword s-${d.severity}`; sev.textContent = d.severity;
    row.append(sev, main); live.prepend(row);
    // the lamp flashes: bob spotted something
    scene.classList.remove("spot"); void scene.offsetWidth; scene.classList.add("spot");
  });
  es.addEventListener("done", () => { stage("done"); message.textContent = "Done. Loading report…"; es.close(); setTimeout(() => location.reload(), 600); });
  es.addEventListener("error", e => {
    if (e.data) { const d = JSON.parse(e.data); message.textContent = d.message; line("✗ " + d.message); }
    es.close(); setTimeout(() => location.reload(), 1500);
  });
})();
