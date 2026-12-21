"use strict";

const search = document.querySelector("#search");
if (search) {
  const filter = document.querySelector("#filter");
  const cards = Array.from(document.querySelectorAll(".profile"));
  function updateList() {
    const term = search.value.trim().toLowerCase();
    let count = 0;
    for (const card of cards) {
      const matches = ["h2", "code"].some(selector =>
        card.querySelector(selector).textContent.toLowerCase().includes(term));
      card.hidden = !matches || (filter.value !== "" && card.dataset.state !== filter.value);
      if (!card.hidden) count++;
    }
    document.querySelector("#matches").textContent = count
      ? count.toLocaleString("fa-IR") + " اتصال" : "موردی پیدا نشد.";
  }
  search.addEventListener("input", updateList);
  filter.addEventListener("change", updateList);
}

const reveal = document.querySelector("#reveal");
if (reveal) {
  reveal.addEventListener("click", () => {
    const field = document.querySelector('[name="proxy_password"]');
    const show = field.type === "password";
    field.type = show ? "text" : "password";
    reveal.textContent = show ? "پنهان کردن رمز پروکسی" : "نمایش رمز پروکسی";
    reveal.setAttribute("aria-pressed", String(show));
  });
}

const pending = document.querySelector("#pending");
const labels = {
  "/check": "در حال بررسی مسیر فعال…",
  "/config/test": "در حال آزمون Gemini…",
  "/config/edit": "در حال بررسی و ذخیرهٔ اتصال…",
  "/upload": "در حال آزمون و فعال‌سازی مسیر اصلی…",
  "/backup/upload": "در حال آزمون مسیر پشتیبان…",
  "/backup/toggle": "در حال تغییر مسیر…",
  "/restore": "در حال بازیابی نسخهٔ پشتیبان…"
};
document.addEventListener("submit", event => {
  const form = event.target;
  if (form.method !== "post") return;
  if (!pending.hidden || (form.dataset.confirm && !window.confirm(form.dataset.confirm))) {
    event.preventDefault();
    return;
  }
  pending.textContent = labels[form.getAttribute("action")] || "در حال انجام درخواست…";
  pending.hidden = false;
  form.setAttribute("aria-busy", "true");
});
window.addEventListener("pageshow", event => {
  pending.hidden = true;
  document.querySelectorAll("[aria-busy]").forEach(form => form.removeAttribute("aria-busy"));
  if (event.persisted) location.reload();
});

const overview = document.querySelector("#overview");
if (overview) {
  let updating = false;
  const refresh = document.querySelector("#refresh");
  async function updateStatus() {
    if (document.hidden || updating || !pending.hidden) return;
    updating = true;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 9000);
    try {
      const response = await fetch("/status", {cache: "no-store", signal: controller.signal});
      if (response.redirected) {
        location.replace("/login");
        return;
      }
      if (!response.ok) throw new Error();
      const state = await response.json();
      if (!pending.hidden) return;
      if (state.active_role !== overview.dataset.role ||
          Number(state.running) !== Number(overview.dataset.running)) {
        location.replace("/");
        return;
      }
      overview.querySelectorAll("[data-field]").forEach(node => {
        const key = node.dataset.field;
        const value = String(state[key]);
        node.textContent = ["connections", "ips", "today", "uptime"].includes(key)
          ? value.replace(/[0-9]/g, digit => "۰۱۲۳۴۵۶۷۸۹"[digit]) : value;
      });
      refresh.textContent = "به‌روز شده در " + new Date().toLocaleTimeString("fa-IR");
    } catch {
      refresh.textContent = "به‌روزرسانی نشد؛ اطلاعات قبلی نمایش داده می‌شود.";
    } finally {
      clearTimeout(timeout);
      updating = false;
    }
  }
  setInterval(updateStatus, 15000);
  document.addEventListener("visibilitychange", updateStatus);
}
