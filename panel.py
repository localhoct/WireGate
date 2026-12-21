"""Persian, server-rendered WireGate views. No database or network access."""
from datetime import datetime, timedelta, timezone
from html import escape


def e(value):
    return escape(str(value), quote=True)


def fa(value):
    return str(value).translate(str.maketrans("0123456789", "۰۱۲۳۴۵۶۷۸۹"))


def size(value):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{value} B"
        value /= 1024


ICONS = {
    "home": "M3 3h7v8H3z M14 3h7v5h-7z M3 15h7v6H3z M14 12h7v9h-7z",
    "wireguard": "M12 2l9 4v5q0 7-9 11Q3 18 3 11V6z M8 12l3 3 5-6",
    "backup": "M3 7l9-5 9 5-9 5z M3 12l9 5 9-5 M3 17l9 5 9-5",
    "usage": "M4 20V10m8 10V4m8 16v-7",
    "settings": "M3 7h3m5 0h10M3 17h10m5 0h3 M6 7a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0-5 0 M13 17a2.5 2.5 0 1 0 5 0a2.5 2.5 0 1 0-5 0",
    "logout": "M10 3H4v18h6 M9 12h12m-5-5 5 5-5 5",
    "pulse": "M2 12h5l3-8 4 16 3-8h5",
}


def icon(name):
    return f'<svg aria-hidden="true" viewBox="0 0 24 24"><path d="{ICONS[name]}"/></svg>'


def hidden(**fields):
    return "".join(f'<input type="hidden" name="{key}" value="{e(value)}">' for key, value in fields.items())


def action(path, label, csrf, confirm="", kind="", **fields):
    prompt = f' data-confirm="{e(confirm)}"' if confirm else ""
    return (f'<form method="post" action="{path}"{prompt}>{hidden(csrf=csrf, **fields)}'
            f'<button class="{kind}" type="submit">{e(label)}</button></form>')


def page(title, body, *, user=True, active="home", notice=None, csrf=""):
    navigation = header = ""
    logo = f'<span class="logo">{icon("pulse")}</span><b dir="ltr">WireGate</b>'
    if user:
        links = [("home", "/", "نمای کلی"), ("wireguard", "/wireguard", "اتصال اصلی"),
                 ("backup", "/backup", "پشتیبان‌ها"), ("usage", "/usage", "مصرف"),
                 ("settings", "/settings", "تنظیمات")]
        items = []
        for key, href, label in links:
            current = ' aria-current="page"' if key == active else ""
            items.append(f'<a href="{href}"{current}>{icon(key)}{label}</a>')
        navigation = f"""<aside><a class="brand" href="/">{logo}</a>
        <nav aria-label="صفحات پنل">{''.join(items)}</nav></aside>"""
        header = f"""<header><h1>{e(title)}</h1><form action="/logout" method="post">
        {hidden(csrf=csrf)}<button class="quiet">{icon('logout')}خروج</button></form></header>"""
    else:
        body = f'<section class="login card"><div class="brand">{logo}</div><h1>{e(title)}</h1>{body}</section>'
    message = ""
    if notice:
        role = "alert" if notice[0] == "error" else "status"
        message = f'<div class="notice {e(notice[0])}" role="{role}">{e(notice[1])}</div>'
    return f"""<!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
    <meta name="theme-color" content="#10141c"><meta name="color-scheme" content="dark">
    <title>{e(title)} · WireGate</title><link rel="stylesheet" href="/static/style.css">
    <script defer src="/static/app.js"></script></head><body class="{'panel' if user else 'guest'}">
    <a class="skip" href="#content">پرش به محتوا</a>{navigation}
    <main id="content">{header}{message}{body}</main>
    <div id="pending" role="status" hidden></div></body></html>""".encode()


def login(nonce):
    return page("ورود به پنل مدیریت", f"""
    <p>برای مدیریت اتصال‌های WireGuard رمز مدیر را وارد کنید.</p>
    <form method="post" action="/login" class="stack">{hidden(nonce=nonce)}
    <label>رمز مدیر<input dir="ltr" type="password" name="password" autocomplete="current-password" required></label>
    <button class="primary">ورود به پنل</button></form>""", user=False)


def chart(rows):
    today = datetime.now(timezone.utc).date()
    totals = {}
    for day, _, up, down, _ in rows:
        totals[day] = totals.get(day, 0) + up + down
    peak = max(1, *totals.values()) if totals else 1
    bars = []
    for offset in range(6, -1, -1):
        day = today - timedelta(days=offset)
        amount = totals.get(day.isoformat(), 0)
        label = "امروز" if not offset else fa(day.strftime("%m/%d"))
        bars.append(f"""<div><bdi>{size(amount)}</bdi>
        <svg viewBox="0 0 32 100" preserveAspectRatio="none" aria-hidden="true">
        <rect x="3" width="26" height="100" rx="4" class="track"/>
        <rect x="3" width="26" y="{100-amount/peak*100:.3f}" height="{amount/peak*100:.3f}" rx="3"/></svg>
        <span>{label}</span></div>""")
    return f"""<section class="card"><div class="line"><h2>مصرف هفت روز اخیر</h2>
    <a href="/usage?days=7">گزارش کامل ←</a></div><div class="chart">{''.join(bars)}</div>
    <small>حجم اتصال‌های بسته‌شده، بر اساس روز میلادی و ساعت UTC</small></section>"""


def overview(state, rows, profiles, csrf):
    running = state["running"]
    selected = state["active_role"]
    controls = ""
    if state["has_profile"]:
        if running:
            controls += action("/check", "آزمون مسیر فعال", csrf, kind="primary", expected=selected)
        controls += action("/toggle", "توقف کامل پروکسی" if running else "راه‌اندازی پروکسی", csrf,
                           "همهٔ اتصال‌های فعال قطع می‌شوند. ادامه می‌دهید؟" if running else "",
                           "danger" if running else "primary", action="stop" if running else "start",
                           expected=selected, origin="home")
    else:
        controls = '<a class="button primary" href="/wireguard">افزودن اتصال اصلی</a>'
    fields = [("آدرس پروکسی", "listener"), ("سرور انتخاب‌شده", "endpoint"),
              ("آخرین IP خروجی", "exit_ip"), ("پایش خودکار", "monitor")]
    details = "".join(f'<div><dt>{label}</dt><dd><bdi data-field="{key}">{e(state[key])}</bdi></dd></div>'
                      for label, key in fields)
    metrics = [("اتصال‌های زنده", "connections"), ("IPهای آنلاین", "ips"),
               ("مصرف امروز · UTC", "today"), ("زمان فعالیت", "uptime")]
    tiles = "".join(f'<article><span>{label}</span><strong data-field="{key}">{e(fa(state[key]))}</strong></article>'
                    for label, key in metrics)
    standby = "".join(f'<li><bdi>{e(row["name"])}</bdi><span>{result_label(row)}</span></li>'
                      for row in profiles if f'backup_{row["id"]}' != selected)
    return f"""<div id="overview" data-role="{e(selected)}" data-running="{int(running)}">
    <section class="card service">
    <div class="line"><span class="badge {'good' if running else ''}">{icon("pulse")}
    {'پروکسی در حال اجرا' if running else 'پروکسی متوقف است'}</span>
    <span id="refresh" role="status">به‌روزرسانی هر ۱۵ ثانیه</span></div>
    <h2>{'مسیر فعال' if running else 'مسیر انتخاب‌شده'} · <bdi data-field="name">{e(state["name"])}</bdi></h2>
    <div class="line"><span data-field="health">{e(state["health"])}</span>
    <span data-field="checked">{e(state["checked"])}</span></div>
    <dl>{details}</dl><div class="actions">{controls}</div></section>
    <div class="metrics">{tiles}</div>
    <div class="split">{chart(rows)}<section class="card"><div class="line"><h2>مسیرهای جایگزین</h2>
    <a href="/backup">مدیریت ←</a></div>
    <ul>{standby or '<li>پشتیبان دیگری ثبت نشده است.</li>'}</ul>
    <small>نتیجهٔ آخرین آزمون هر پشتیبان، به ترتیب اولویت</small></section></div></div>"""


def result_label(row):
    if not row or not row["checked_at"]:
        return "آزمون نشده"
    return "آخرین آزمون موفق" if row["connected"] else "ناموفق یا متوقف"


def upload(cfg, csrf, primary, current=""):
    path = "/upload" if primary else "/backup/upload"
    test = ""
    confirm = ""
    if primary:
        test = f"""<div class="pair"><label>IP مقصد آزمون<input name="test_ip" dir="ltr" value="{e(cfg['test_ip'])}" required>
        <small>در محدودهٔ AllowedIPs باشد.</small></label>
        <label>پورت TCP<input type="number" min="1" max="65535" name="test_port" value="{e(cfg['test_port'])}" required></label></div>
        <p>پس از آزمون موفق، این مسیر فعال می‌شود و اتصال‌های قبلی قطع می‌شوند.</p>"""
        confirm = ' data-confirm="مسیر اصلی جایگزین و فعال شود؟"' if current else ""
    label = "آزمون، ذخیره و فعال‌سازی" if primary else "آزمون Gemini و افزودن پشتیبان"
    return f"""<section class="card"><h2>{'جایگزینی اتصال اصلی' if current else 'افزودن اتصال'}</h2>
    <p>از فایل WireGuard با کلید خصوصی مستقل استفاده کنید. حداکثر حجم ۶۴ کیلوبایت است.</p>
    <form class="stack" action="{path}" method="post" enctype="multipart/form-data"{confirm}>{hidden(csrf=csrf)}
    <div class="pair"><label>فایل پیکربندی (.conf)<input name="config" type="file" accept=".conf,text/plain" required></label>
    <label>نام نمایشی<input name="name" maxlength="48" value="{e(current)}" required></label></div>
    {test}<button class="primary">{label}</button></form></section>"""


def profile(row, health, role, rank, active, primary_exists, checked, csrf):
    primary = role == "primary"
    name = row["name"]
    status = result_label(health)
    badge = '<span class="badge good">مسیر فعال</span>' if active else ""
    tag = "اصلی" if primary else f"اولویت {fa(rank)}"
    edit = f'<a class="button" href="/config/edit?role={role}">ویرایش</a>'
    test = action("/config/test", "آزمون Gemini", csrf, role=role)
    if primary:
        switch = ""
        delete = action("/delete-config", "حذف اتصال اصلی", csrf,
                        "اتصال اصلی و کلید آن حذف می‌شوند." + (" پروکسی هم متوقف می‌شود." if active else "") + " ادامه می‌دهید؟", "danger")
    else:
        label = ("بازگشت به مسیر اصلی" if primary_exists else "توقف کامل پروکسی") if active else "فعال‌سازی"
        prompt = label if active else f"تغییر مسیر به «{name}»"
        switch = action("/backup/toggle", label, csrf, prompt + "؟ اتصال‌های جاری قطع می‌شوند.",
                        "primary" if not active else "", id=row["id"], action="stop" if active else "start")
        delete = action("/backup/delete", "حذف", csrf, f"«{name}» حذف شود؟" +
                        (" مسیر عوض می‌شود یا پروکسی متوقف خواهد شد." if active else ""), "danger", id=row["id"])
    state = "unknown" if not health or not health["checked_at"] else "ok" if health["connected"] else "failed"
    return f"""<article class="card profile" data-state="{state}">
    <div class="line"><div class="actions"><small>{tag}</small><h2><bdi>{e(name)}</bdi></h2>{badge}</div>
    <span>{status}</span></div><div class="line"><code>{e(row['endpoint'])}</code>
    <small>آخرین بررسی · <bdi>{e(checked)}</bdi></small></div>
    <div class="actions">{switch}{test}{edit}
    <details><summary>جزئیات و حذف</summary><p>محدوده‌های مجاز</p>
    <code>{e(row['allowed_ips'])}</code><p>IP خروجی ثبت‌شده · <bdi>{e(health['exit_ip'] if health and health['exit_ip'] else 'نامشخص')}</bdi></p>
    {delete}</details></div></article>"""


def backups(cards, monitor, cfg, csrf):
    add = upload(cfg, csrf, False) if len(cards) < 50 else "<p>ظرفیت ۵۰ پشتیبان تکمیل است.</p>"
    return f"""<div class="line"><h2>{fa(len(cards))} از ۵۰ پشتیبان</h2><a href="#add">افزودن پشتیبان ↓</a></div>
    <p>{e(monitor)} · اولویت بر اساس ترتیب ثبت است. مسیر فعال در ابتدای فهرست قرار دارد.</p>
    <div class="pair"><label>جست‌وجو در نام یا سرور<input id="search" type="search"></label>
    <label>آخرین وضعیت<select id="filter"><option value="">همه</option><option value="ok">موفق</option>
    <option value="failed">ناموفق یا متوقف</option><option value="unknown">آزمون نشده</option></select></label></div>
    <p id="matches" role="status"></p><div id="profiles">{''.join(cards) or '<p>هنوز پشتیبانی ثبت نشده است.</p>'}</div>
    <div id="add">{add}</div>"""


def editor(name, role, text, csrf):
    back = "/wireguard" if role == "primary" else "/backup"
    return f"""<section class="card"><p>آزمون مسیر فعال باعث قطع موقت اتصال‌ها می‌شود. در صورت شکست، پنل تلاش می‌کند نسخهٔ قبلی را بازگرداند.</p>
    <form action="/config/edit" method="post" class="stack">
    {hidden(csrf=csrf, role=role)}<label>نام اتصال<input name="name" maxlength="48" value="{e(name)}" required></label>
    <label>پیکربندی WireGuard<textarea name="config" dir="ltr" rows="18" maxlength="65536" spellcheck="false" required>{e(text)}</textarea>
    <small>برای حفظ کلیدها عبارت‌های جایگزین را تغییر ندهید. برای تعویض کلید مقدار جدید را وارد کنید.</small></label>
    <div class="actions"><button class="primary">آزمون و ذخیره</button><a class="button" href="{back}">انصراف</a></div></form></section>"""


def settings_page(cfg, csrf, mini):
    def field(name, label, kind="text", attrs="", hint=""):
        value = "" if name == "telegram_token" else e(cfg.get(name, ""))
        note = f"<small>{e(hint)}</small>" if hint else ""
        return f'<label>{label}<input dir="ltr" type="{kind}" name="{name}" value="{value}" {attrs}>{note}</label>'

    checked = "checked" if cfg["monitor_enabled"] == "1" else ""
    token_note = "برای حفظ توکن فعلی خالی بگذارید." if cfg.get("telegram_token") else "از BotFather دریافت کنید."
    return f"""<form action="/settings" method="post" class="stack"
    data-confirm="ذخیرهٔ تنظیمات، پروکسی فعال را دوباره راه‌اندازی می‌کند. ادامه می‌دهید؟">
    {hidden(csrf=csrf)}
    <section class="card stack"><h2>دسترسی به پروکسی</h2>
    <div class="pair">{field('proxy_bind','آدرس شنونده',attrs='required')}
    {field('proxy_port','پورت','number','min="1024" max="65535" required')}</div>
    <label>IP یا شبکه‌های مجاز<textarea dir="ltr" name="proxy_allow_ips" maxlength="2048" rows="3">{e(cfg['proxy_allow_ips'])}</textarea>
    <small>با ویرگول انگلیسی جدا کنید. فهرست خالی فقط اتصال محلی را مجاز می‌کند.</small></label>
    <div class="pair">{field('proxy_user','نام کاربری',attrs='required maxlength="64"')}
    {field('proxy_password','رمز پروکسی','password','required minlength="16" maxlength="64" autocomplete="new-password"')}</div>
    <button type="button" id="reveal" aria-pressed="false">نمایش رمز پروکسی</button>
    <p>ارتباط کلاینت تا شنوندهٔ SOCKS5 رمزگذاری نمی‌شود. دسترسی شبکه را محدود کنید.</p></section>
    <section class="card stack"><h2>پایش و تغییر مسیر</h2>
    <label class="check"><input type="checkbox" name="monitor_enabled" value="1" {checked}>پایش و بازیابی خودکار</label>
    <div class="pair">{field('check_interval_minutes','فاصلهٔ بررسی (دقیقه)','number','min="1" max="1440" required')}
    {field('restart_interval_hours','راه‌اندازی مجدد (ساعت)','number','min="1" max="720" required')}</div></section>
    <section class="card stack"><h2>ربات تلگرام</h2>
    <div class="pair">{field('telegram_token','توکن ربات','password','autocomplete="new-password"',token_note)}
    {field('telegram_chat_id','شناسهٔ عددی گفتگو')}</div>
    <p>{e(mini)}</p>
    {field('backup_interval_days','فاصلهٔ ارسال نسخهٔ پشتیبان (روز)','number','min="1" max="30" required')}
    <p>فایل ارسالی شامل کلیدها و پایگاه داده است. فقط از گفت‌وگوی مورد اعتماد استفاده کنید.</p>
    <label class="check"><input type="checkbox" name="clear_telegram" value="1">حذف تنظیمات ربات</label></section>
    <button class="primary">ذخیره و اعمال تنظیمات</button></form>
    <details class="card"><summary>بازیابی نسخهٔ پشتیبان پنل</summary>
    <p>فایل‌های اتصال و پایگاه داده جایگزین می‌شوند. برای ورود دوباره به رمز مدیر داخل نسخهٔ پشتیبان نیاز دارید.</p>
    <form class="stack" action="/restore" method="post" enctype="multipart/form-data"
    data-confirm="همهٔ تنظیمات و اتصال‌های فعلی با نسخهٔ داخل فایل جایگزین شوند؟">
    {hidden(csrf=csrf)}<label>فایل ZIP معتبر<input type="file" name="restore_archive" accept=".zip" required></label>
    <button class="danger">بررسی و بازیابی</button></form></details>"""


def usage(days, clients, gateway):
    up = sum(c["up"] for c in clients)
    down = sum(c["down"] for c in clients)
    options = "".join(f'<option value="{n}" {"selected" if days == n else ""}>{fa(n)} روز</option>'
                      for n in sorted({1, 7, 30, 90, days}))
    online = "".join(f'<li><code>{e(c["ip"])}</code>{fa(c["connections"])} اتصال</li>' for c in gateway["clients"])
    cards = []
    for item in clients:
        amount = item["up"] + item["down"]
        percent = item["down"] * 100 / amount if amount else 0
        rows = "".join(f'<tr><th scope="row"><bdi>{e(day)}</bdi></th><td>{size(d)}</td><td>{size(u)}</td><td>{fa(n)}</td></tr>'
                       for day, u, d, n in item["days"])
        cards.append(f"""<article class="card"><div class="line"><code>{e(item['ip'])}</code>
        <strong dir="ltr">{size(amount)}</strong></div>
        <progress max="100" value="{percent:.2f}" aria-label="سهم دریافت از مصرف"></progress>
        <div class="line"><span>دریافت <bdi>{size(item['down'])}</bdi></span>
        <span>ارسال <bdi>{size(item['up'])}</bdi></span><span>{fa(item['connections'])} اتصال</span></div>
        <details><summary>جزئیات روزانه</summary><div class="scroll" tabindex="0">
        <table><thead><tr><th>روز (UTC)</th><th>دریافت</th><th>ارسال</th><th>اتصال</th></tr></thead>
        <tbody>{rows}</tbody></table></div></details></article>""")
    return f"""<form class="actions" method="get"><label>بازهٔ گزارش<select name="days">{options}</select></label>
    <button>نمایش گزارش</button></form>
    <div class="metrics"><article>کل مصرف<strong>{size(up+down)}</strong></article>
    <article>دریافت<strong>{size(down)}</strong></article><article>ارسال<strong>{size(up)}</strong></article>
    <article>IPهای ثبت‌شده<strong>{fa(len(clients))}</strong></article></div>
    <section class="card"><h2>اتصال‌های زنده · {fa(gateway['connections'])}</h2>
    <ul>{online or '<li>اتصال فعالی وجود ندارد.</li>'}</ul></section>
    <h2>مصرف به تفکیک IP</h2><p>مصرف هر اتصال پس از پایان آن ثبت می‌شود. مبنای روزها UTC است.</p>
    {''.join(cards) or '<p>در این بازه مصرفی ثبت نشده است.</p>'}"""
