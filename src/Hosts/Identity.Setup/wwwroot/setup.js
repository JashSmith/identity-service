const state = { step: 1, themes: [], selectedTheme: "" };

const form = document.getElementById("wizard");
const panels = [...document.querySelectorAll(".panel")];
const indicators = [...document.querySelectorAll(".step")];
const next = document.getElementById("next");
const back = document.getElementById("back");
const submit = document.getElementById("submit");
const error = document.getElementById("error");
const done = document.getElementById("done");

const featureLabels = { sms: "پیامک", email: "ایمیل", ldap: "Active Directory" };

function showError(message) {
    error.textContent = message || "";
    error.hidden = !message;
}

function showStep(step) {
    state.step = step;
    panels.forEach(p => p.classList.toggle("is-active", Number(p.dataset.step) === step));
    indicators.forEach(i => {
        const n = Number(i.dataset.indicator);
        i.classList.toggle("is-current", n === step);
        i.classList.toggle("is-done", n < step);
    });
    back.hidden = step === 1;
    next.hidden = step === 5;
    submit.hidden = step !== 5;
    showError("");
    if (step === 5) fillSummary();
}

function features() {
    return ["sms", "email", "ldap"].filter(id => document.getElementById(`feature-${id}`).checked);
}

function smtpValues() {
    const port = Number(document.getElementById("smtp-port").value);
    return {
        host: document.getElementById("smtp-host").value.trim(),
        port: port || 587,
        from: document.getElementById("smtp-from").value.trim(),
        username: document.getElementById("smtp-username").value.trim() || null,
        password: document.getElementById("smtp-password").value || null,
        security: document.getElementById("smtp-security").value,
    };
}

function validSmtp() {
    const smtp = smtpValues();
    if (!smtp.host) return "آدرس سرور ایمیل را وارد کنید.";
    if (!Number.isInteger(smtp.port) || smtp.port < 1 || smtp.port > 65535) return "درگاه سرور ایمیل باید بین ۱ تا ۶۵۵۳۵ باشد.";
    if (!smtp.from.includes("@")) return "نشانی فرستنده ایمیل معتبر نیست.";
    return "";
}

function validStep(step) {
    if (step === 1) {
        const name = document.getElementById("org-name").value.trim();
        const realm = document.getElementById("org-realm").value.trim();
        if (name.length < 2) return "نام سازمان را کامل کنید.";
        if (!/^[a-z0-9][a-z0-9._-]{1,49}$/.test(realm)) return "شناسه سازمان باید با حرف یا رقم انگلیسی شروع شود و فقط حروف کوچک انگلیسی، رقم، نقطه، خط تیره و زیرخط داشته باشد.";
        return "";
    }
    if (step === 2) {
        const username = document.getElementById("admin-username").value.trim();
        const password = document.getElementById("admin-password").value;
        const confirm = document.getElementById("admin-password-confirm").value;
        if (username.length < 3) return "نام کاربری مدیر باید دست‌کم ۳ نویسه باشد.";
        if (password.length < 8) return "رمز عبور باید دست‌کم ۸ نویسه باشد.";
        if (password !== confirm) return "رمز عبور و تکرار آن یکسان نیستند.";
        return "";
    }
    if (step === 3 && !state.selectedTheme) return "یکی از قالب‌های صفحه ورود را انتخاب کنید.";
    if (step === 4 && features().includes("email")) return validSmtp();
    return "";
}

function fillSummary() {
    document.getElementById("sum-name").textContent = document.getElementById("org-name").value.trim();
    document.getElementById("sum-realm").textContent = document.getElementById("org-realm").value.trim();
    document.getElementById("sum-admin").textContent = document.getElementById("admin-username").value.trim();
    const theme = state.themes.find(t => t.name === state.selectedTheme);
    document.getElementById("sum-theme").textContent = theme ? theme.label : state.selectedTheme;
    const chosen = features().map(id => featureLabels[id]);
    document.getElementById("sum-features").textContent = chosen.length ? chosen.join("، ") : "بدون امکانات اضافه";
}

function renderThemes(themes) {
    state.themes = themes;
    state.selectedTheme = themes.length ? themes[0].name : "";
    document.getElementById("themes").innerHTML = themes.map((t, index) => `
        <label class="theme">
            <input type="radio" name="loginTheme" value="${t.name}" ${index === 0 ? "checked" : ""} />
            <strong>${t.label}</strong>
            <small>${t.description}</small>
        </label>`).join("");
    document.querySelectorAll('input[name="loginTheme"]').forEach(input =>
        input.addEventListener("change", () => { state.selectedTheme = input.value; }));
}

function renderExisting(realms) {
    const section = document.getElementById("existing");
    const list = document.getElementById("existing-list");
    section.hidden = realms.length === 0;
    list.innerHTML = realms.map(realm => `
        <li><button type="button" class="button button--ghost" data-realm="${realm}">اتصال به <span class="ltr">${realm}</span></button></li>`).join("");
    list.querySelectorAll("button[data-realm]").forEach(button => button.addEventListener("click", () => adopt(button.dataset.realm, button)));
}

async function adopt(realm, button) {
    if (!confirm(`سازمان «${realm}» به این سامانه وصل شود؟`)) return;
    button.disabled = true;
    showError("");
    try {
        const response = await fetch("api/setup/adopt", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ realm }),
        });
        const body = await response.json().catch(() => ({}));
        if (!response.ok) {
            showError(body.error || "اتصال سازمان ناموفق بود.");
            button.disabled = false;
            return;
        }
        form.hidden = true;
        document.querySelector(".steps").hidden = true;
        done.hidden = false;
    } catch {
        showError("ارتباط با سرویس راه‌اندازی قطع شد.");
        button.disabled = false;
    }
}

// The mail server fields show only for an organization that uses email.
function syncSmtpVisibility() {
    document.getElementById("smtp").hidden = !document.getElementById("feature-email").checked;
}

async function testSmtp() {
    const button = document.getElementById("smtp-test");
    const result = document.getElementById("smtp-result");
    const problem = validSmtp();
    result.hidden = false;
    result.classList.remove("is-error", "is-ok");
    if (problem) {
        result.textContent = problem;
        result.classList.add("is-error");
        return;
    }
    button.disabled = true;
    result.textContent = "در حال آزمایش...";
    try {
        const response = await fetch("api/setup/smtp/test", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(smtpValues()),
        });
        const body = await response.json().catch(() => ({}));
        result.textContent = response.ok ? "اتصال به سرور ایمیل برقرار شد." : (body.error || "اتصال به سرور ایمیل برقرار نشد.");
        result.classList.add(response.ok ? "is-ok" : "is-error");
    } catch {
        result.textContent = "ارتباط با سرویس راه‌اندازی قطع شد.";
        result.classList.add("is-error");
    } finally {
        button.disabled = false;
    }
}

async function loadStatus() {
    try {
        const response = await fetch("api/setup/status");
        const status = await response.json();
        document.getElementById("console-link").href = status.consoleUrl || "http://localhost:5090";
        // The setup service sends name, label and description of every installed layout.
        renderThemes(status.themes || []);
        renderExisting(status.existingRealms || []);
        if (status.configured) {
            form.hidden = true;
            document.querySelector(".steps").hidden = true;
            document.querySelector(".lead").textContent = "این سامانه از قبل راه‌اندازی شده است. برای مدیریت سازمان وارد کنسول شوید.";
            done.hidden = false;
            document.querySelector("#done h2").textContent = "سامانه آماده است";
            document.querySelector("#done p").textContent = "سازمان از قبل ساخته شده و سرویس‌ها در حال شروع هستند.";
        }
    } catch {
        showError("ارتباط با سرویس راه‌اندازی برقرار نشد. صفحه را دوباره بارگذاری کنید.");
    }
}

next.addEventListener("click", () => {
    const problem = validStep(state.step);
    if (problem) return showError(problem);
    showStep(state.step + 1);
});

back.addEventListener("click", () => showStep(state.step - 1));

form.addEventListener("submit", async event => {
    event.preventDefault();
    const problem = validStep(4);
    if (problem) return showError(problem);
    submit.disabled = true;
    submit.textContent = "در حال ساخت...";
    showError("");
    try {
        const response = await fetch("api/setup/organization", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                name: document.getElementById("org-name").value.trim(),
                realm: document.getElementById("org-realm").value.trim(),
                adminUsername: document.getElementById("admin-username").value.trim(),
                adminPassword: document.getElementById("admin-password").value,
                loginTheme: state.selectedTheme,
                features: features(),
                smtp: features().includes("email") ? smtpValues() : null,
            }),
        });
        const body = await response.json().catch(() => ({}));
        if (!response.ok) {
            showError(body.error || "ساخت سازمان ناموفق بود. دوباره تلاش کنید.");
            submit.disabled = false;
            submit.textContent = "ساخت سازمان";
            return;
        }
        form.hidden = true;
        document.querySelector(".steps").hidden = true;
        done.hidden = false;
    } catch {
        showError("ارتباط با سرویس راه‌اندازی قطع شد. دوباره تلاش کنید.");
        submit.disabled = false;
        submit.textContent = "ساخت سازمان";
    }
});

document.getElementById("org-name").addEventListener("input", event => {
    const realm = document.getElementById("org-realm");
    if (realm.dataset.touched === "true") return;
    const slug = event.target.value.trim().toLowerCase()
        .replace(/\s+/g, "-")
        .replace(/[^a-z0-9._-]/g, "")
        .replace(/-{2,}/g, "-")
        .replace(/^[-._]+|[-._]+$/g, "")
        .slice(0, 50);
    if (slug && /^[a-z0-9]/.test(slug)) realm.value = slug;
});

document.getElementById("org-realm").addEventListener("input", event => {
    event.target.dataset.touched = event.target.value ? "true" : "false";
});

document.querySelectorAll('.features input[type="checkbox"]').forEach(input => {
    input.addEventListener("change", () => {
        syncSmtpVisibility();
        document.getElementById("smtp-result").hidden = true;
    });
});

document.getElementById("smtp-test").addEventListener("click", testSmtp);

showStep(1);
loadStatus();
