"use strict";
// Owner ad slot. Renders into every [data-ad-place] element.
// Honest by design: visible «تبلیغ» label, close button that disables
// ads in this browser (localStorage), no tracking identifiers — the
// click counter on the server is aggregate only.
(function () {
  const OFF_KEY = "gg-ads-off";
  const off = () => { try { return localStorage.getItem(OFF_KEY) === "1"; } catch { return false; } };
  if (off()) return;

  function render(slot, place, ad) {
    const box = document.createElement("aside");
    box.className = "gg-ad";
    box.setAttribute("aria-label", ad.label || "تبلیغ");
    const label = document.createElement("span");
    label.className = "pill gg-ad-label";
    label.textContent = ad.label || "تبلیغ";
    const close = document.createElement("button");
    close.type = "button";
    close.className = "gg-ad-close";
    close.textContent = "✕";
    close.title = "بستن تبلیغ — دیگر نشان نده";
    close.setAttribute("aria-label", close.title);
    close.addEventListener("click", () => {
      try { localStorage.setItem(OFF_KEY, "1"); } catch { /* still hide now */ }
      document.querySelectorAll(".gg-ad").forEach((n) => n.remove());
    });
    const body = document.createElement(ad.link ? "a" : "div");
    body.className = "gg-ad-body";
    if (ad.link) {
      body.href = ad.link;
      body.target = "_blank";
      body.rel = "noopener sponsored";
      body.addEventListener("click", () => {
        fetch("/api/ads/click", {
          method: "POST", keepalive: true,
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ place }),
        }).catch(() => {});
      });
    }
    if (ad.image && /^https:\/\//.test(ad.image)) {
      const img = document.createElement("img");
      img.src = ad.image;
      img.alt = ad.text || "تبلیغ";
      img.loading = "lazy";
      img.referrerPolicy = "no-referrer"; // never leak the panel/sub URL to the image host
      body.append(img);
    }
    const col = document.createElement("div");
    col.className = "gg-ad-col";
    col.append(label);
    if (ad.text) {
      const text = document.createElement("div");
      text.className = "gg-ad-text";
      text.textContent = ad.text; // textContent: ad text can never inject HTML
      col.append(text);
    }
    body.append(col);
    if (ad.link) {
      const cta = document.createElement("span");
      cta.className = "gg-ad-cta";
      cta.textContent = "مشاهده";
      body.append(cta);
    }
    box.append(body, close);
    slot.replaceChildren(box);
  }

  document.querySelectorAll("[data-ad-place]").forEach((slot) => {
    const place = slot.getAttribute("data-ad-place");
    fetch("/api/ads?place=" + encodeURIComponent(place), { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (!data || !data.ad) return;
        if (place === "sub_title") {
          // Subscription title ad: honest label stays visible.
          window.__ggOrigTitle = window.__ggOrigTitle || document.title;
          document.title = window.__ggOrigTitle + " | " + (data.ad.label || "تبلیغ") + ": " + (data.ad.text || "");
          const t = document.createElement("p");
          t.className = "gg-ad-title";
          const b = document.createElement("b");
          b.textContent = data.ad.label || "تبلیغ";
          t.append(b, document.createTextNode(data.ad.text || ""));
          slot.replaceChildren(t);
          return;
        }
        render(slot, place, data.ad);
      })
      .catch(() => { /* no ad is a fine outcome */ });
  });
})();
