import { api, attempt, btn, chip, debounce, empty, h, input, put, select } from "./util.js";
import { showFile, showFinding } from "./findings.js";

const TYPES = [["app", "应用"], ["module", "模块"], ["tech", "技术"], ["endpoint", "端点"], ["dependency", "依赖"]];
const TYPE_NAME = Object.fromEntries(TYPES);
const R = { app: 20, module: 12, tech: 10, endpoint: 6, dependency: 8 };
const STATUS = [["", "全部状态"], ["vuln", "有漏洞 / 有风险 CVE"], ["suspicious", "可疑"], ["ok", "正常"], ["unaudited", "未审"]];
const css = name => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

function statusLabel(n) {
  if (n.type === "endpoint") return { vuln: "有漏洞", suspicious: "可疑", ok: "正常", unaudited: "未审" }[n.status] || "未审";
  if (n.type === "dependency") return n.status === "vuln" ? `保留 ${n.cve_count || 0} 个 CVE` : "无保留 CVE";
  return "";
}

function drawShape(ctx, n, x, y) {
  const r = R[n.type] || 8;
  ctx.beginPath();
  if (n.type === "app") {
    ctx.moveTo(x, y - r); ctx.lineTo(x + r, y); ctx.lineTo(x, y + r); ctx.lineTo(x - r, y); ctx.closePath();
  } else if (n.type === "module") {
    ctx.roundRect(x - r, y - r * 0.7, r * 2, r * 1.4, 3);
  } else if (n.type === "tech") {
    ctx.moveTo(x, y - r); ctx.lineTo(x + r, y + r * 0.7); ctx.lineTo(x - r, y + r * 0.7); ctx.closePath();
  } else if (n.type === "dependency") {
    ctx.rect(x - r * 0.8, y - r * 0.8, r * 1.6, r * 1.6);
  } else {
    ctx.arc(x, y, r, 0, Math.PI * 2);
  }
}

function color(n) {
  if (n.type === "app") return css("--accent");
  if (n.type === "module") return css("--info");
  if (n.type === "tech") return "#16a085";
  if (n.type === "dependency") return n.status === "vuln" ? css("--bad") : css("--good");
  return { vuln: css("--bad"), suspicious: css("--warn"), ok: css("--good"), unaudited: css("--muted") }[n.status] || css("--muted");
}

function findingList(n) {
  if (!(n.findings || []).length) return null;
  return [h("h4", {}, `关联发现（${n.findings.length}）`),
    n.findings.map(f => h("button", { class: "quote", type: "button", onclick: () => showFinding(f, n.findings, () => {}) },
      h("code", {}, f.message), h("small", { class: "mono" }, `${f.file}:${f.line || "?"} · ${f.severity || ""}`)))];
}

function endpointBlock(pid, n) {
  return [
    h("dl", { class: "kv" },
      h("dt", {}, "方法"), h("dd", { class: "mono" }, n.method),
      h("dt", {}, "路径"), h("dd", { class: "mono", style: { overflowWrap: "anywhere" } }, n.path),
      h("dt", {}, "位置"), h("dd", { class: "mono" }, n.file, n.line ? `:${n.line}` : ""),
      h("dt", {}, "审计"), h("dd", {}, chip(statusLabel(n), n.status === "vuln" ? "bad" : n.status === "suspicious" ? "warn" : n.status === "ok" ? "good" : "")),
      n.auth && [h("dt", {}, "鉴权"), h("dd", {}, { anonymous: "免登录", login: "需登录", permission: "需权限", unknown: "未知" }[n.auth] || n.auth)],
      n.auth_default && [h("dt", {}, "默认配置"), h("dd", {}, { anonymous: "免登录", login: "需登录", permission: "需权限" }[n.auth_default] || n.auth_default)],
      (n.features || []).length > 0 && [h("dt", {}, "功能"), h("dd", {}, n.features.map(f => chip(f)))],
      n.note && [h("dt", {}, "结论"), h("dd", {}, n.note)]),
    n.file && btn("打开源码", () => showFile(pid, n.file, n.line), { ico: "open" }),
    findingList(n),
  ];
}

function dependencyBlock(n) {
  return [
    h("dl", { class: "kv" },
      h("dt", {}, "组件"), h("dd", { class: "mono" }, n.dependency || n.label),
      n.group && [h("dt", {}, "厂商"), h("dd", { class: "mono" }, n.group)],
      h("dt", {}, "版本"), h("dd", { class: "mono" }, n.version || "—"),
      h("dt", {}, "CVE"), h("dd", {}, statusLabel(n))),
    (n.cves || []).length > 0 && [h("h4", {}, "保留的 CVE"),
      h("div", { class: "stack" }, n.cves.map(c => h("div", { class: "quote" },
        h("code", {}, c.cve || ""), h("small", {}, `CVSS ${c.cvss ?? "—"}${c.summary ? ` · ${c.summary}` : ""}`))))],
    findingList(n),
  ];
}

function moduleBlock(n, collapsed, toggle) {
  return [
    h("dl", { class: "kv" }, h("dt", {}, "模块"), h("dd", { class: "mono" }, n.label), h("dt", {}, "源文件"), h("dd", {}, n.files || 0)),
    btn(collapsed ? "展开这一层的端点" : "收起这一层的端点", toggle, { ico: collapsed ? "plus" : "minus" }),
  ];
}

export function assetsView(project) {
  const pid = project.id;
  const types = new Set(TYPES.map(t => t[0]));
  const state = { status: "", q: "", selected: null, hover: null, matches: new Set(), context: new Set() };
  const collapsed = new Set();
  const view = { x: 0, y: 0, k: 1 };
  const canvas = h("canvas", { "aria-label": "资产图谱", role: "img" });
  const wrap = h("div", { class: "assets-canvas" }, canvas);
  const side = h("div", { class: "assets-side" }, h("p", { class: "muted" }, "点一个节点看详情"));
  const bar = h("div", { class: "assets-bar row wrap" });
  const legend = h("div", { class: "assets-bar row wrap muted" });
  const el = h("div", { class: "assets" });
  const ctx = canvas.getContext("2d");
  let data = null, sim = null, linkForce = null, observer = null, parentOf = new Map(), drag = null, pan = null;

  function visible() {
    const q = state.q.trim().toLowerCase();
    const keep = new Set(), matches = new Set(), context = new Set();
    const shownEndpoint = n => !collapsed.has(parentOf.get(n.id));
    for (const n of data.nodes) {
      if (!types.has(n.type)) continue;
      if (state.status && n.status && n.status !== state.status) continue;
      const hit = !!q && String(n.label || n.id).toLowerCase().includes(q);
      if (hit) matches.add(n.id);
      if (n.type === "endpoint") {
        if (hit || !q || shownEndpoint(n)) keep.add(n.id);
      } else {
        keep.add(n.id);
      }
    }
    // Matches keep their ancestors visible, and ancestors count as lit context.
    for (const id of [...matches]) {
      let p = parentOf.get(id);
      while (p) {
        keep.add(p);
        context.add(p);
        p = parentOf.get(p);
      }
      if (types.has("app")) { keep.add("app"); context.add("app"); }
    }
    if (types.has("app")) keep.add("app");
    const nodes = data.nodes.filter(n => keep.has(n.id));
    const edges = data.edges.filter(e => keep.has(e.src) && keep.has(e.dst)).map(e => ({ source: e.src, target: e.dst, kind: e.kind }));
    state.matches = matches;
    state.context = context;
    return { nodes, edges };
  }

  function label(n) {
    const text = String(n.label || n.id);
    return text.length > 46 ? text.slice(0, 45) + "…" : text;
  }

  function paint() {
    if (!canvas.clientWidth) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.setTransform(dpr * view.k, 0, 0, dpr * view.k, dpr * view.x, dpr * view.y);
    const panel = css("--panel"), text = css("--text"), muted = css("--muted"), line = css("--line2");
    const searching = !!state.q.trim() && state.matches.size > 0;
    ctx.save();
    ctx.globalAlpha = searching ? 0.12 : 0.55;
    ctx.strokeStyle = line;
    ctx.lineWidth = 1;
    for (const e of linkForce?.links() || []) {
      const s = e.source, t = e.target;
      if (!s || !t) continue;
      ctx.beginPath(); ctx.moveTo(s.x, s.y); ctx.lineTo(t.x, t.y); ctx.stroke();
    }
    ctx.restore();
    const vis = sim?.nodes?.() || [];
    for (const n of vis) {
      const dim = searching && !state.matches.has(n.id) && !state.context.has(n.id);
      ctx.save();
      ctx.globalAlpha = dim ? 0.16 : 1;
      if (n === state.selected) {
        ctx.beginPath(); ctx.arc(n.x, n.y, (R[n.type] || 8) + 5, 0, Math.PI * 2);
        ctx.strokeStyle = css("--accent"); ctx.lineWidth = 2; ctx.stroke();
      }
      if (searching && state.matches.has(n.id)) {
        ctx.beginPath(); ctx.arc(n.x, n.y, (R[n.type] || 8) + 6, 0, Math.PI * 2);
        ctx.strokeStyle = css("--accent"); ctx.lineWidth = 2; ctx.stroke();
      }
      ctx.fillStyle = color(n);
      drawShape(ctx, n, n.x, n.y);
      ctx.fill();
      if (n === state.hover) { ctx.strokeStyle = text; ctx.lineWidth = 1.5; ctx.stroke(); }
      if ((n.type === "endpoint" || n.type === "dependency") && (n.findings || []).length > 0) {
        const bx = n.x + (R[n.type] || 6) * 0.9, by = n.y - (R[n.type] || 6) * 0.9;
        ctx.beginPath(); ctx.arc(bx, by, 6.5, 0, Math.PI * 2);
        ctx.fillStyle = css("--bad"); ctx.fill();
        ctx.fillStyle = "#fff"; ctx.font = "600 9px system-ui, sans-serif"; ctx.textAlign = "center";
        ctx.fillText(String(n.findings.length), bx, by + 3);
      }
      const show = n === state.selected || n === state.hover || n.type === "app" || n.type === "module" || n.type === "tech"
        || (n.type === "dependency" && (vis.length < 120 || n.status === "vuln")) || (searching && state.matches.has(n.id));
      if (show) {
        const t = label(n), at = n.y + (R[n.type] || 8) + 13;
        ctx.font = (n.type === "app" ? "600 " : "") + '12px system-ui, "Microsoft YaHei", sans-serif';
        ctx.textAlign = "center";
        ctx.lineWidth = 3;
        ctx.strokeStyle = panel;
        ctx.strokeText(t, n.x, at);
        ctx.fillStyle = n.type === "app" ? text : muted;
        ctx.fillText(t, n.x, at);
      }
      ctx.restore();
    }
  }

  function pinApp() {
    if (!sim) return;
    const app = sim.nodes().find(n => n.type === "app");
    if (app) { app.fx = canvas.clientWidth / 2; app.fy = canvas.clientHeight / 2; }
  }

  function layout() {
    if (!data) return;
    const d3 = window.d3;
    if (!d3 || !d3.forceSimulation) {
      put(wrap, empty("图谱组件没有加载", "检查 web/static/vendor/ 下的 d3-force 文件"));
      return;
    }
    const { nodes, edges } = visible();
    if (!nodes.length) {
      sim?.stop(); sim = null; linkForce = null;
      paint();
      return;
    }
    sim?.stop();
    linkForce = d3.forceLink(edges).id(n => n.id).distance(e => e.kind === "contains" ? 110 : e.kind === "exposes" ? 58 : 80).strength(0.55);
    sim = d3.forceSimulation(nodes)
      .force("link", linkForce)
      .force("charge", d3.forceManyBody().strength(n => n.type === "module" ? -260 : n.type === "app" ? -500 : -95))
      .force("center", d3.forceCenter(canvas.clientWidth / 2, canvas.clientHeight / 2))
      .force("collide", d3.forceCollide().radius(n => (R[n.type] || 8) + 5));
    for (const n of nodes) { if (n.x == null) { n.x = canvas.clientWidth / 2 + (Math.random() - 0.5) * 240; n.y = canvas.clientHeight / 2 + (Math.random() - 0.5) * 240; } }
    pinApp();
    sim.on("tick", paint);
    sim.alpha(0.9).restart();
    paint();
  }

  function resize() {
    const r = wrap.getBoundingClientRect(), dpr = Math.min(window.devicePixelRatio || 1, 2);
    const w = Math.max(1, Math.floor(r.width)), hgt = Math.max(1, Math.floor(r.height));
    canvas.style.width = w + "px"; canvas.style.height = hgt + "px";
    canvas.width = Math.floor(w * dpr); canvas.height = Math.floor(hgt * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    pinApp();
    if (sim) sim.alpha(0.5).restart();
    paint();
  }

  function details(n) {
    state.selected = n;
    if (!n) { put(side, h("p", { class: "muted" }, "点一个节点看详情")); return; }
    const toggle = () => {
      if (collapsed.has(n.id)) collapsed.delete(n.id); else collapsed.add(n.id);
      details(n); layout();
    };
    put(side,
      h("div", { class: "row wrap" }, chip(TYPE_NAME[n.type] || n.type),
        n.status && chip(statusLabel(n), n.status === "vuln" ? "bad" : n.status === "suspicious" ? "warn" : n.status === "ok" ? "good" : ""),
        n.type === "module" && chip(collapsed.has(n.id) ? "已收起" : "已展开")),
      h("h3", { class: "assets-title" }, n.label || n.id),
      n.type === "endpoint" ? endpointBlock(pid, n)
        : n.type === "dependency" ? dependencyBlock(n)
          : n.type === "module" ? moduleBlock(n, collapsed.has(n.id), toggle)
            : n.type === "tech" ? h("p", { class: "muted" }, "从依赖和源码里识别出的技术栈。")
              : h("p", { class: "muted" }, "项目根节点。模块、技术、端点和依赖都挂在它下面。"));
    paint();
  }

  function hit(ev) {
    if (!sim) return null;
    const r = canvas.getBoundingClientRect();
    const x = (ev.clientX - r.left - view.x) / view.k, y = (ev.clientY - r.top - view.y) / view.k;
    let best = null, bestD = Infinity;
    for (const n of sim.nodes()) {
      const d = Math.hypot(n.x - x, n.y - y);
      if (d < (R[n.type] || 8) + 6 && d < bestD) { best = n; bestD = d; }
    }
    return best;
  }

  function syncBar() {
    const counts = (data?.nodes || []).reduce((m, n) => (m[n.type] = (m[n.type] || 0) + 1, m), {});
    put(bar,
      TYPES.map(([k, name]) => btn(name + (counts[k] ? ` ${counts[k]}` : ""), () => {
        if (types.has(k)) types.delete(k); else types.add(k);
        syncBar(); layout();
      }, { kind: types.has(k) ? "primary" : "" })),
      h("div", { class: "spacer" }),
      select(STATUS, state.status, v => { state.status = v; layout(); }, { "aria-label": "按状态筛选" }),
      input({ type: "search", placeholder: "搜索端点、模块、依赖", value: state.q, "aria-label": "搜索资产",
        oninput: debounce(e => { state.q = e.target.value; layout(); }, 120) }),
      btn("展开全部模块", () => { collapsed.clear(); layout(); }),
      btn("收起全部模块", () => { for (const n of data.nodes) if (n.type === "module") collapsed.add(n.id); layout(); }),
      btn("重置视图", () => { view.x = 0; view.y = 0; view.k = 1; paint(); }));
    const s = data?.stats || {};
    put(legend, `节点 ${s.nodes ?? 0} · 边 ${s.edges ?? 0} · 端点 ${s.endpoints ?? 0} · 依赖 ${s.dependencies ?? 0} · 关联发现 ${s.findings ?? 0}`,
      data && data.nodes.length > 400 && h("span", {}, "（节点超过 400，默认只展开两层，点模块看细节）"),
      h("span", {}, "滚轮缩放，拖动空白处平移"));
  }

  canvas.addEventListener("pointerdown", ev => {
    const n = hit(ev);
    if (!n) {
      pan = { sx: ev.clientX, sy: ev.clientY, vx: view.x, vy: view.y };
      try { canvas.setPointerCapture(ev.pointerId); } catch { /* synthetic or already released */ }
      canvas.style.cursor = "grabbing";
      return;
    }
    drag = n;
    n.fx = n.x; n.fy = n.y;
    try { canvas.setPointerCapture(ev.pointerId); } catch { /* synthetic or already released */ }
    if (sim) sim.alphaTarget(0.25).restart();
    details(n);
  });
  canvas.addEventListener("pointermove", ev => {
    if (pan) {
      view.x = pan.vx + ev.clientX - pan.sx;
      view.y = pan.vy + ev.clientY - pan.sy;
      paint();
      return;
    }
    const n = drag ? drag : hit(ev);
    if (drag) {
      const r = canvas.getBoundingClientRect();
      drag.fx = (ev.clientX - r.left - view.x) / view.k;
      drag.fy = (ev.clientY - r.top - view.y) / view.k;
    } else if (n !== state.hover) {
      state.hover = n; canvas.style.cursor = n ? "pointer" : "grab"; paint();
    }
  });
  canvas.addEventListener("pointerup", ev => {
    if (pan) {
      pan = null;
      canvas.style.cursor = "grab";
    }
    if (drag) {
      if (drag.type !== "app") { drag.fx = null; drag.fy = null; }
      drag = null;
      if (sim) sim.alphaTarget(0);
    }
    try { canvas.releasePointerCapture(ev.pointerId); } catch { /* already released */ }
  });
  canvas.addEventListener("pointercancel", () => {
    pan = null;
    if (drag) {
      if (drag.type !== "app") { drag.fx = null; drag.fy = null; }
      drag = null;
    }
    if (sim) sim.alphaTarget(0);
    canvas.style.cursor = "grab";
  });
  canvas.addEventListener("wheel", ev => {
    ev.preventDefault();
    const r = canvas.getBoundingClientRect(), px = ev.clientX - r.left, py = ev.clientY - r.top;
    const k = Math.min(4, Math.max(0.25, view.k * (ev.deltaY < 0 ? 1.15 : 1 / 1.15)));
    view.x = px - (px - view.x) * (k / view.k);
    view.y = py - (py - view.y) * (k / view.k);
    view.k = k;
    paint();
  }, { passive: false });
  canvas.addEventListener("dblclick", ev => {
    const n = hit(ev);
    if (n && n.type === "module") {
      if (collapsed.has(n.id)) collapsed.delete(n.id); else collapsed.add(n.id);
      details(n); layout();
    }
  });

  async function load() {
    const d = await attempt(api(`/api/projects/${pid}/assets`));
    if (!d) { put(el, empty("读取失败", "刷新页面再试一次")); return; }
    data = d;
    parentOf = new Map((d.edges || []).filter(e => e.kind === "exposes").map(e => [e.dst, e.src]));
    if (d.nodes.length > 400) for (const n of d.nodes) if (n.type === "module") collapsed.add(n.id);
    syncBar();
    observer = new ResizeObserver(resize);
    observer.observe(wrap);
    resize();
    layout();
  }

  put(el, bar, h("div", { class: "assets-main" }, h("div", { class: "assets-body" }, wrap), legend), side);
  load();
  return {
    el,
    stop() { sim?.stop(); observer?.disconnect(); },
  };
}
