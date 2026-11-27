"use strict";

const by = (id) => document.getElementById(id);
const createDialog = by("create-dialog");
const exportDialog = by("export-dialog");
const revokeDialog = by("revoke-dialog");
let currentData,
  credentials,
  revokeTarget,
  createRequest,
  overviewRequest,
  refreshTimer,
  toastTimer;
const pollInterval = 10000;
const colors = getComputedStyle(document.documentElement);
const statusText = {
  online: "最近在线",
  inactive: "未在线",
  pending: "等待生效",
  revoking: "等待撤销",
  revoked: "已撤销",
};
const sizeUnits = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
const rates = ["bps", "Kbps", "Mbps", "Gbps", "Tbps"];
const sessionKey = "zxvpn.session";
let session = sessionStorage.getItem(sessionKey);
function setSession(value) {
  session = value;
  if (value) sessionStorage.setItem(sessionKey, value);
  else sessionStorage.removeItem(sessionKey);
}

function unit(value, units, base) {
  if (value == null) return "—";
  let index = 0;
  while (value >= base && index < units.length - 1) {
    value /= base;
    index++;
  }
  return value.toFixed(index > 0 && value < 10 ? 1 : 0) + " " + units[index];
}

function time(value) {
  return value
    ? new Date(value * 1000).toLocaleString("zh-CN", { hour12: false })
    : "—";
}

function duration(value) {
  if (!value) return "—";
  if (value >= 86400)
    return (
      Math.floor(value / 86400) +
      " 天 " +
      Math.floor((value % 86400) / 3600) +
      " 时"
    );
  if (value >= 3600)
    return (
      Math.floor(value / 3600) +
      " 时 " +
      Math.floor((value % 3600) / 60) +
      " 分"
    );
  if (value >= 60) return Math.floor(value / 60) + " 分钟";
  return value + " 秒";
}

function text(id, value) {
  const element = by(id);
  const label = String(value ?? "");
  if (element.textContent !== label) element.textContent = label;
}
function message(id, value) {
  text(id, value);
  by(id).hidden = !value;
}

function loggedIn(yes) {
  by("login-view").hidden = yes;
  by("console").hidden = !yes;
  if (!yes) {
    setSession(null);
    clearTimeout(refreshTimer);
    clearTimeout(toastTimer);
    message("global-status", "");
    overviewRequest?.controller.abort();
    overviewRequest = null;
    for (const dialog of [createDialog, exportDialog, revokeDialog])
      if (dialog.open) dialog.close();
    clearExport();
    currentData = null;
    revokeTarget = null;
    by("filter").value = "";
    by("state-filter").value = "all";
    by("device-rows").replaceChildren();
    by("token").focus();
  }
}

async function api(path, body, signal) {
  const headers = {};
  const requestSession = session;
  if (requestSession) headers.Authorization = "Bearer " + requestSession;
  const init = { headers, cache: "no-store", credentials: "omit", signal };
  if (body !== undefined) {
    init.method = "POST";
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body);
  }
  const response = await fetch(path, init);
  const data = await response.json();
  if (!response.ok) {
    if (response.status === 401 && path !== "/api/login" && session === requestSession) {
      loggedIn(false);
      message("login-error", "会话已结束，请重新登录。");
    }
    throw new Error(data.error || "请求失败");
  }
  return data;
}

function toast(value) {
  clearTimeout(toastTimer);
  message("global-status", value);
  toastTimer = setTimeout(() => message("global-status", ""), 4500);
}

function gauge(id, value, label) {
  if (value == null) {
    by(id).removeAttribute("value");
  } else {
    by(id).value = value;
  }
  text(id + "-value", label);
}

function drawChart() {
  const canvas = by("chart");
  const width = canvas.clientWidth,
    height = canvas.clientHeight;
  if (!width || !height) return;
  const ratio = Math.min(devicePixelRatio || 1, 2);
  canvas.width = width * ratio;
  canvas.height = height * ratio;
  const ctx = canvas.getContext("2d");
  ctx.scale(ratio, ratio);

  const data = currentData?.history || [];
  const right = 10,
    left = Math.min(84, width / 3),
    top = 13,
    bottom = height - 25;
  const latest = data.at(-1);
  const maximum = Math.max(
    1000,
    ...data.flatMap((p) => [p.down || 0, p.up || 0]),
  );
  const scale =
    Math.ceil(maximum / 10 ** Math.floor(Math.log10(maximum))) *
    10 ** Math.floor(Math.log10(maximum));
  ctx.font = "11px monospace";
  for (let i = 0; i < 4; i++) {
    const y = bottom - ((bottom - top) * i) / 3;
    ctx.beginPath();
    ctx.strokeStyle = colors.getPropertyValue("--chart-grid");
    ctx.moveTo(left, y);
    ctx.lineTo(width - right, y);
    ctx.stroke();
    ctx.fillStyle = colors.getPropertyValue("--chart-label");
    ctx.textAlign = "right";
    ctx.fillText(unit((scale * i) / 3, rates, 1000), left - 8, y + 4);
  }
  for (const [i, label] of [
    [0, "10 分钟前"],
    [1, "现在"],
  ]) {
    ctx.textAlign = i ? "right" : "left";
    ctx.fillText(label, i ? width - right : left, height - 6);
  }
  if (!latest) return;
  for (const [key, dash] of [
    ["down", []],
    ["up", [4, 4]],
  ]) {
    ctx.strokeStyle = colors.getPropertyValue("--chart-" + key);
    ctx.setLineDash(dash);
    ctx.lineWidth = 2;
    ctx.beginPath();
    let drawing = false;
    for (const p of data) {
      if (p[key] == null || p.time < latest.time - 600) {
        drawing = false;
        continue;
      }
      const x =
        left + ((width - left - right) * (p.time - latest.time + 600)) / 600;
      const y = bottom - ((bottom - top) * p[key]) / scale;
      if (drawing) ctx.lineTo(x, y);
      else ctx.moveTo(x, y);
      drawing = true;
    }
    ctx.stroke();
  }
}

function cell(row, label, value) {
  const item = row.insertCell();
  if (label) item.dataset.label = label;
  if (value !== undefined) item.textContent = value;
  return item;
}

function renderDevices() {
  if (!currentData) return;
  const term = by("filter").value.trim().toLowerCase();
  const state = by("state-filter").value;
  const devices = currentData.devices.filter((d) => {
    const revoked = d.state === "revoked" || d.state === "revoking";
    const matchesState =
      state === "all" ||
      (state === "revoked" && revoked) ||
      (state === "enabled" && !revoked) ||
      (state === "online" && d.state === "online");
    return matchesState && (d.name.toLowerCase().includes(term) || d.ip.includes(term));
  });
  const fragment = document.createDocumentFragment();
  for (const d of devices) {
    const row = document.createElement("tr");
    const name = document.createElement("strong"),
      address = document.createElement("small");
    name.textContent = d.name;
    address.textContent = d.ip;
    cell(row).append(name, address);
    const badge = document.createElement("span");
    badge.className = "badge";
    badge.dataset.state = d.state;
    badge.textContent = statusText[d.state] || d.state;
    cell(row, "状态").append(badge);
    cell(row, "累计下载", unit(d.down, sizeUnits, 1024));
    cell(row, "累计上传", unit(d.up, sizeUnits, 1024));
    cell(row, "最近握手", time(d.handshake));
    const actions = cell(row);
    actions.className = "row-actions";
    if (d.state !== "revoked" && d.state !== "revoking") {
      for (const [type, label] of [
        ["export", "导出"],
        ["revoke", "撤销"],
      ]) {
        const button = document.createElement("button");
        button.dataset.action = type;
        button.dataset.id = d.id;
        button.textContent = label;
        button.setAttribute("aria-label", label + " " + d.name);
        actions.append(button);
      }
    }
    fragment.append(row);
  }
  const active = document.activeElement?.dataset;
  const id = active?.id,
    action = active?.action;
  by("device-rows").replaceChildren(fragment);
  if (id && action) {
    const replacement = [...by("device-rows").querySelectorAll("button")].find(
      (b) => b.dataset.id === id && b.dataset.action === action,
    );
    (replacement || by("filter")).focus({ preventScroll: true });
  }
  by("device-table").hidden = devices.length === 0;
  message(
    "device-empty",
    devices.length
      ? ""
      : term || state !== "all"
        ? "没有匹配设备"
        : "还没有设备。点击「新增链接」创建。",
  );
}

function changedDevices(previous, devices) {
  if (!previous || previous.length !== devices.length) return true;
  return devices.some((d, i) => {
    const old = previous[i];
    return d.id !== old.id || d.name !== old.name || d.ip !== old.ip ||
      d.state !== old.state || d.handshake !== old.handshake ||
      d.down !== old.down || d.up !== old.up;
  });
}

function render(data) {
  const previous = currentData;
  currentData = data;
  const host = data.host;
  const active = data.history.at(-1);
  text("endpoint", data.endpoint);
  text(
    "health",
    {
      ready: "隧道接口就绪",
      pending: "设备正在同步",
      unavailable: "隧道接口不可用",
    }[data.status],
  );
  by("health").dataset.state = data.status;
  message(
    "connection-error",
    !data.storage_ok
      ? "设备数据写入异常，请检查服务器存储。"
      : data.status === "pending"
        ? "有设备变更正在重试，请确认最终状态。"
        : "",
  );
  text("online", data.online ?? "—");
  text(
    "online-detail",
    data.enabled + " 个启用 · 近 " + data.online_window / 60 + " 分钟握手",
  );
  text("download", unit(data.down, sizeUnits, 1024));
  text("upload", unit(data.up, sizeUnits, 1024));
  text("uptime", duration(host.uptime));
  text(
    "sample",
    data.sampled ? "隧道采样 " + time(data.sampled) : "等待首次隧道采样",
  );
  text("interface", data.interface + " · MTU " + data.mtu);
  gauge("cpu", host.cpu, host.cpu == null ? "—" : host.cpu.toFixed(1) + "%");
  gauge(
    "memory",
    host.memory_total ? (host.memory_used / host.memory_total) * 100 : null,
    host.memory_total
      ? unit(host.memory_used, sizeUnits, 1024) +
          " / " +
          unit(host.memory_total, sizeUnits, 1024)
      : "—",
  );
  gauge(
    "disk",
    host.disk_total ? (host.disk_used / host.disk_total) * 100 : null,
    host.disk_total
      ? unit(host.disk_used, sizeUnits, 1024) +
          " / " +
          unit(host.disk_total, sizeUnits, 1024)
      : "—",
  );
  text("load", host.load || "—");
  text("rate-down", unit(active?.down, rates, 1000));
  text("rate-up", unit(active?.up, rates, 1000));
  by("chart-empty").hidden = data.history.some((p) => p.down != null);
  text(
    "device-detail",
    data.devices.length +
      " / " +
      data.peer_limit +
      " 条设备记录 · 每台设备使用独立链接",
  );
  if (!previous || previous.history.at(-1)?.time !== active?.time) drawChart();
  if (changedDevices(previous?.devices, data.devices)) renderDevices();
}

function refresh(afterMutation = false) {
  if (by("console").hidden || document.hidden) return Promise.resolve();
  if (overviewRequest) {
    const pending = overviewRequest.done;
    return afterMutation ? pending.then(() => refresh()) : pending;
  }
  clearTimeout(refreshTimer);
  const request = { controller: new AbortController() };
  overviewRequest = request;
  request.done = api("/api/overview", undefined, request.controller.signal)
    .then((data) => {
      if (overviewRequest === request) render(data);
    })
    .catch((err) => {
      if (overviewRequest !== request) return;
      message(
        "connection-error",
        err.message + "。最后一次采样仍显示在看板上。",
      );
      text("health", "采样连接中断");
      by("health").dataset.state = "unavailable";
      text("online", "—");
    })
    .finally(() => {
      if (overviewRequest !== request) return;
      overviewRequest = null;
      if (!document.hidden) refreshTimer = setTimeout(refresh, pollInterval);
    });
  return request.done;
}

function clearExport() {
  credentials = null;
  by("export-link").value = "";
  text("export-status", "");
}

async function showExport(id) {
  const result = await api("/api/devices/" + id + "/export", {});
  if (by("console").hidden) return;
  credentials = result;
  by("export-link").value = result.link;
  text("export-status", "");
  if (!exportDialog.open) exportDialog.showModal();
}

function saveFile(name, content) {
  const url = URL.createObjectURL(
    new Blob([content], { type: "text/plain;charset=utf-8" }),
  );
  const anchor = document.createElement("a");
  anchor.download = name;
  anchor.href = url;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function submit(form, errorId, action) {
  const button = form.querySelector('button[type="submit"]');
  button.disabled = true;
  message(errorId, "");
  try {
    await action();
  } catch (err) {
    message(errorId, err.message);
  } finally {
    button.disabled = false;
  }
}

by("login-form").addEventListener("submit", (event) => {
  event.preventDefault();
  submit(event.currentTarget, "login-error", async () => {
    const result = await api("/api/login", { token: by("token").value.trim() });
    setSession(result.session);
    by("token").value = "";
    loggedIn(true);
    await refresh();
  });
});
by("logout").addEventListener("click", async () => {
  try {
    await api("/api/logout", {});
    loggedIn(false);
  } catch (err) {
    toast(err.message);
  }
});
by("new-device").addEventListener("click", () => {
  by("create-form").reset();
  createRequest = null;
  message("create-error", "");
  createDialog.showModal();
});
by("create-form").addEventListener("submit", (event) => {
  event.preventDefault();
  submit(event.currentTarget, "create-error", async () => {
    const name = by("device-name").value;
    if (createRequest?.name !== name) {
      const bytes = crypto.getRandomValues(new Uint8Array(12));
      createRequest = {
        name,
        request_id: Array.from(bytes, (n) =>
          n.toString(16).padStart(2, "0"),
        ).join(""),
      };
    }
    const result = await api("/api/devices", createRequest);
    createDialog.close();
    refresh(true);
    try {
      await showExport(result.id);
    } catch (err) {
      toast("链接已创建。导出失败，请在设备列表重试。");
    }
  });
});
by("device-rows").addEventListener("click", async (event) => {
  const button = event.target.closest("button");
  if (!button) return;
  const d = currentData.devices.find((d) => d.id === button.dataset.id);
  if (!d) return;
  if (button.dataset.action === "export") {
    button.disabled = true;
    try {
      await showExport(d.id);
    } catch (err) {
      toast(err.message);
    } finally {
      button.disabled = false;
    }
  } else {
    revokeTarget = d.id;
    text(
      "revoke-detail",
      "撤销「" + d.name + "」后，该设备的链接将失效，历史流量仍会保留。",
    );
    message("revoke-error", "");
    revokeDialog.showModal();
  }
});
by("revoke-form").addEventListener("submit", (event) => {
  event.preventDefault();
  submit(event.currentTarget, "revoke-error", async () => {
    const result = await api("/api/devices/" + revokeTarget + "/revoke", {});
    revokeDialog.close();
    toast(result.applied ? "链接已撤销" : "撤销已保存，正在等待服务端生效。");
    await refresh(true);
  });
});
for (const b of document.querySelectorAll("[data-close]")) {
  b.addEventListener("click", () => {
    if (b.dataset.close === "export-dialog") clearExport();
    by(b.dataset.close).close();
  });
}
exportDialog.addEventListener("cancel", clearExport);
exportDialog.addEventListener("close", clearExport);
by("copy-conf").addEventListener("click", async () => {
  if (!credentials) return;
  try {
    await navigator.clipboard.writeText(credentials.config);
    text("export-status", "已复制配置");
  } catch {
    text("export-status", "浏览器无法访问剪贴板，可使用「下载配置」。");
  }
});
by("copy-link").addEventListener("click", async () => {
  if (!credentials) return;
  try {
    await navigator.clipboard.writeText(credentials.link);
    text("export-status", "已复制");
  } catch {
    by("export-link").select();
    text("export-status", "链接已选中，可用系统快捷键复制。");
  }
});
by("save-link").addEventListener(
  "click",
  () =>
    credentials &&
    saveFile(
      credentials.filename.replace(/\.conf$/, ".txt"),
      credentials.link + "\n",
    ),
);
by("save-conf").addEventListener(
  "click",
  () => credentials && saveFile(credentials.filename, credentials.config),
);
by("filter").addEventListener("input", renderDevices);
by("state-filter").addEventListener("change", renderDevices);
new ResizeObserver(drawChart).observe(by("chart"));
function markNav() {
  for (const link of document.querySelectorAll("nav a")) {
    if (link.hash === (location.hash || "#overview"))
      link.setAttribute("aria-current", "location");
    else link.removeAttribute("aria-current");
  }
}
window.addEventListener("hashchange", markNav);
markNav();
document.addEventListener("visibilitychange", () => {
  if (document.hidden) {
    clearTimeout(refreshTimer);
  } else {
    refresh();
  }
});
api("/api/session")
  .then((d) => {
    loggedIn(d.authenticated);
    if (d.authenticated) refresh();
  })
  .catch((err) => message("login-error", err.message));
