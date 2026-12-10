import { api, attempt, chip, drawer, dur, empty, h, loading, panel, put, table, TASK } from "./util.js";

const LIVE = t => t.state === "queued" || t.state === "running";
const UNIT_KIND = {
  brief: "侦察", sink: "sink 反向追链", chain: "断链续追", endpoint: "接口审计", dependency: "依赖追链",
  review: "复核", secret: "硬编码判真伪", gap: "补缺口", hunt: "自由审计",
};
const UNIT_STATE = { done: ["完成", "good"], answered: ["已作答，未归档", "warn"], failed: ["失败", "bad"] };

function engineTable(rows) {
  return table({
    columns: [
      { label: "分段", cell: e => h("span", { class: "mono" }, e.segment || e.text), class: "" },
      { label: "用时", cell: e => dur(e.seconds), class: "num nw" },
      { label: "命中", cell: e => e.hits ?? "—", class: "num nw" },
      { label: "结果", cell: e => e.ok === false ? chip("失败", "bad") : chip("完成", "good"), class: "nw" },
      { label: "来源", cell: e => e.resumed ? chip("断点续跑", "info") : chip("新扫", ""), class: "nw" },
    ],
    rows,
    id: e => `${e.ts}-${e.segment}`,
    emptyText: "",
  });
}

function taskCard(t) {
  const events = t.events || [];
  const steps = events.filter(e => e.kind !== "engine");
  const engines = events.filter(e => e.kind === "engine");
  return h("details", { class: "task-log", open: LIVE(t) },
    h("summary", {},
      chip(...(TASK[t.state] || [t.state, ""])), h("b", {}, t.label),
      t.stage && LIVE(t) && h("span", { class: "muted" }, t.stage),
      h("span", { class: "spacer" }),
      h("span", { class: "mono muted" }, t.started || t.created),
      h("span", { class: "muted" }, dur(t.elapsed_s))),
    h("div", { class: "pad" },
      t.error && h("p", { class: "c-bad" }, t.error),
      engines.length > 0 && [h("h4", {}, "引擎分段"), engineTable(engines)],
      steps.length > 0
        ? [h("h4", {}, "阶段"), h("ol", { class: "steps" }, steps.map(e => h("li", {},
            h("b", {}, e.at), h("span", {}, e.text))))]
        : h("p", { class: "muted" }, "没有记录到阶段")));
}

function unitDrawer(u) {
  drawer(`审计单元 · ${u.title || u.id}`, h("div", { class: "pad" },
    h("dl", { class: "kv" },
      h("dt", {}, "类型"), h("dd", {}, UNIT_KIND[u.kind] || u.kind || "—"),
      h("dt", {}, "状态"), h("dd", {}, chip(...(UNIT_STATE[u.state] || [u.state || "—", ""]))),
      u.note && [h("dt", {}, "结论"), h("dd", {}, u.note)],
      u.error && [h("dt", {}, "错误"), h("dd", { class: "c-bad" }, u.error)],
      h("dt", {}, "时间"), h("dd", {}, u.at || "—"),
      h("dt", {}, "用时"), h("dd", {}, dur(u.seconds)),
      u.model && [h("dt", {}, "模型"), h("dd", { class: "mono" }, u.model)],
      h("dt", {}, "读取"), h("dd", {}, `${u.reads || 0} 次`)),
    Array.isArray(u.read_files) && u.read_files.length > 0
      ? [h("h4", {}, `读过的文件（${u.read_files.length}）`), h("ul", { class: "mono" }, u.read_files.map(f => h("li", {}, f)))]
      : h("p", { class: "muted" }, "没有记录读过的文件")));
}

function unitsTable(units) {
  return table({
    columns: [
      { label: "时间", cell: u => u.at || "—", class: "mono nw" },
      { label: "类型", cell: u => UNIT_KIND[u.kind] || u.kind, class: "nw" },
      { label: "单元", cell: u => [h("div", { class: "t1" }, u.title || u.id), u.note && h("div", { class: "t2 wrap" }, u.note)] },
      { label: "状态", cell: u => chip(...(UNIT_STATE[u.state] || [u.state || "—", ""])), class: "nw" },
      { label: "读取", cell: u => u.reads || 0, class: "num nw" },
      { label: "用时", cell: u => dur(u.seconds), class: "num nw" },
    ],
    rows: units,
    id: u => u.id,
    onRow: unitDrawer,
    emptyText: "还没有 agent 单元记录",
  });
}

export function scanlogView(project) {
  const el = h("div", { class: "scanlog" }, loading());
  let timer = null, seq = 0;

  function draw(d) {
    const tasks = d.tasks || [], units = d.units || [];
    const running = tasks.some(LIVE);
    put(el,
      h("div", { class: "meta" }, `最近 ${tasks.length} 个任务 · agent 单元 ${units.length}`, running && chip("有任务在运行", "info live")),
      tasks.length
        ? h("div", { class: "stack" }, tasks.map(taskCard))
        : empty("没有记录到阶段", "运行一次扫描后，这里会按任务列出阶段、引擎分段和 agent 单元。"),
      units.length > 0 && panel("agent 单元", h("span", { class: "muted" }, `${units.length} 个，点开看读过的文件`), unitsTable(units)));
  }

  async function load() {
    clearTimeout(timer);
    const mine = ++seq;
    const d = await attempt(api(`/api/projects/${project.id}/scanlog`));
    if (mine !== seq || !el.isConnected) return;
    if (!d) {
      put(el, empty("读取失败", "刷新页面再试一次"));
      return;
    }
    draw(d);
    if ((d.tasks || []).some(LIVE)) timer = setTimeout(load, 3000);
  }

  load();
  return { el, stop() { clearTimeout(timer); seq++; } };
}
