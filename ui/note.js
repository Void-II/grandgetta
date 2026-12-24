"use strict";
// Owner ad slot. Renders into every [data-gg-slot] element.
// Honest by design: visible «تبلیغ» label, close button that disables
// ads in this browser (localStorage), no tracking identifiers — the
// click counter on the server is aggregate only.
(function () {
  const OFF_KEY = "gg-notes-off";
  // Panel language: English by default, Persian when gg-lang=fa.
  const FA = (() => { try { return localStorage.getItem("gg-lang") === "fa"; } catch { return false; } })();
  const FA_STR = {
    "This free VPN stays alive with user support.": "این VPN رایگان با حمایت کاربران زنده می‌ماند.",
    "Support free internet": "حمایت از اینترنت آزاد",
    "Ad": "تبلیغ", "Sponsor: ": "اسپانسر: ",
    "This subscription is free thanks to the sponsor: ": "این اشتراک با حمایت اسپانسر رایگان است: ",
    " GB": " گیگ", " days": " روز", "View": "مشاهده",
    "Close ad — don't show again": "بستن تبلیغ — دیگر نشان نده",
    "Report harmful ad": "گزارش تبلیغ مخرب", "Support": "حمایت",
  };
  const t = (en) => (FA ? (FA_STR[en] || en) : en);
  // Server-stored ad labels are Persian values; translate for display in EN.
  const trLabel = (v) => (!FA && v === "تبلیغ") ? "Ad" : (!FA && v === "اسپانسر") ? "Sponsor" : (!FA && v === "حمایت") ? "Support" : v;
  const off = () => { try { return localStorage.getItem(OFF_KEY) === "1"; } catch { return false; } };
  // Closing the sponsor banner must not hide the owner's separate
  // support link, so there is no early return here.

  function supportRow(support) {
    if (!support || !/^https:\/\//.test(support.link || "")) return null;
    const row = document.createElement("div");
    row.className = "gg-note-support";
    const tx = document.createElement("span");
    tx.textContent = t("This free VPN stays alive with user support.");
    const a = document.createElement("a");
    a.className = "gg-note-support-cta";
    a.href = support.link;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    a.referrerPolicy = "no-referrer"; // never leak the subscription URL
    a.textContent = support.text || t("Support free internet"); // textContent: no HTML injection
    row.append(tx, a);
    return row;
  }

  function render(slot, place, ad, support) {
    const box = document.createElement("aside");
    box.className = "gg-note";
    box.setAttribute("aria-label", trLabel(ad.label || t("Ad")));
    const label = document.createElement("span");
    label.className = "pill gg-note-label";
    label.textContent = trLabel(ad.label || t("Ad"));
    const close = document.createElement("button");
    close.type = "button";
    close.className = "gg-note-close";
    close.textContent = "✕";
    close.title = t("Close ad — don't show again");
    close.setAttribute("aria-label", close.title);
    close.addEventListener("click", () => {
      try { localStorage.setItem(OFF_KEY, "1"); } catch { /* still hide now */ }
      document.querySelectorAll(".gg-note").forEach((n) => n.remove());
    });
    const body = document.createElement(ad.link ? "a" : "div");
    body.className = "gg-note-body";
    if (ad.link) {
      body.href = ad.link;
      body.target = "_blank";
      body.rel = "noopener sponsored";
      body.addEventListener("click", () => {
        fetch("/api/note/click", {
          method: "POST", keepalive: true,
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ place }),
        }).catch(() => {});
      });
    }
    if (ad.image && (/^https:\/\//.test(ad.image) || ad.image === "/api/note/pic")) {
      const img = document.createElement("img");
      img.src = ad.image;
      img.alt = ad.text || t("Ad");
      img.loading = "lazy";
      img.referrerPolicy = "no-referrer"; // never leak the panel/sub URL to the image host
      body.append(img);
    }
    const col = document.createElement("div");
    col.className = "gg-note-col";
    col.append(label);
    if (ad.sponsor_name) {
      const sn = document.createElement("div");
      sn.className = "gg-note-text";
      sn.textContent = t("Sponsor: ") + ad.sponsor_name;
      col.append(sn);
    }
    if (ad.free_quota_gb > 0) {
      const fp = document.createElement("div");
      fp.className = "gg-note-text";
      fp.textContent = t("This subscription is free thanks to the sponsor: ")
        + ad.free_quota_gb + t(" GB") + (ad.free_days > 0 ? " / " + ad.free_days + t(" days") : "");
      col.append(fp);
    }
    if (ad.text) {
      const text = document.createElement("div");
      text.className = "gg-note-text";
      text.textContent = ad.text; // textContent: ad text can never inject HTML
      col.append(text);
    }
    body.append(col);
    if (ad.link) {
      const cta = document.createElement("span");
      cta.className = "gg-note-cta";
      cta.textContent = t("View");
      body.append(cta);
    }
    const report = document.createElement("button");
    report.type = "button";
    report.className = "gg-note-close";
    report.textContent = "⚑";
    report.title = t("Report harmful ad");
    report.setAttribute("aria-label", report.title);
    report.addEventListener("click", () => {
      fetch("/api/note/report", { method: "POST", keepalive: true,
        headers: { "Content-Type": "application/json" }, body: "{}" }).catch(() => {});
      report.textContent = "✓";
    });
    if (ad && ad.text !== undefined || ad && ad.sponsor_name || ad && ad.image) {
      box.append(body, report, close);
    } else {
      const labelOnly = document.createElement("span");
      labelOnly.className = "pill gg-note-label";
      labelOnly.textContent = t("Support");
      box.append(labelOnly);
    }
    const sup = supportRow(support);
    if (sup) box.append(sup);
    slot.replaceChildren(box);
  }

  document.querySelectorAll("[data-gg-slot]").forEach((slot) => {
    const place = slot.getAttribute("data-gg-slot");
    fetch("/api/note?place=" + encodeURIComponent(place), { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (!data) return;
        if (!data.ad) {
          // Support-only: no sponsor live, but the owner still asks
          // for support beside the free subscription.
          const sup = place === "sub" ? supportRow(data.support) : null;
          if (sup) {
            const box = document.createElement("aside");
            box.className = "gg-note";
            box.setAttribute("aria-label", t("Support"));
            const label = document.createElement("span");
            label.className = "pill gg-note-label";
            label.textContent = t("Support");
            box.append(label, sup);
            slot.replaceChildren(box);
          }
          return;
        }
        if (off() && !(place === "sub" && data.support)) return;
        if (place === "sub_title") {
          // Subscription title ad: honest label stays visible.
          window.__ggOrigTitle = window.__ggOrigTitle || document.title;
          document.title = window.__ggOrigTitle + " | " + trLabel(data.ad.label || t("Ad")) + ": " + (data.ad.text || "");
          const t = document.createElement("p");
          t.className = "gg-note-title";
          const b = document.createElement("b");
          b.textContent = trLabel(data.ad.label || t("Ad"));
          t.append(b, document.createTextNode(data.ad.text || ""));
          slot.replaceChildren(t);
          return;
        }
        render(slot, place, off() ? { label: t("Support") } : data.ad, data.support);
      })
      .catch(() => { /* no ad is a fine outcome */ });
  });
})();
