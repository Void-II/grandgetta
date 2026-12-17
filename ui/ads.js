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
    box.style.cssText = "position:relative;border:1px solid #d9d9d9;border-radius:8px;" +
      "padding:14px 16px;margin:12px 0;background:#fffdf5;color:#1f1f1f;font-size:14px;line-height:1.9";
    const label = document.createElement("span");
    label.textContent = ad.label || "تبلیغ";
    label.style.cssText = "position:absolute;top:6px;inset-inline-end:10px;font-size:11px;" +
      "color:#8a6d00;background:#fff3cd;border-radius:4px;padding:0 6px";
    const close = document.createElement("button");
    close.type = "button";
    close.textContent = "✕ بستن تبلیغ";
    close.title = "دیگر تبلیغ نشان نده";
    close.style.cssText = "position:absolute;bottom:6px;inset-inline-end:10px;font-size:11px;" +
      "border:0;background:none;color:#595959;cursor:pointer";
    close.addEventListener("click", () => {
      try { localStorage.setItem(OFF_KEY, "1"); } catch { /* still hide now */ }
      document.querySelectorAll(".gg-ad").forEach((n) => n.remove());
    });
    const body = document.createElement(ad.link ? "a" : "div");
    if (ad.link) {
      body.href = ad.link;
      body.target = "_blank";
      body.rel = "noopener sponsored";
      body.style.cssText = "color:inherit;text-decoration:none;display:block";
      body.addEventListener("click", () => {
        // Count the click (aggregate only), never block navigation.
        fetch("/api/ads/click", {
          method: "POST", keepalive: true,
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ place }),
        }).catch(() => {});
      });
    }
    if (ad.image) {
      const img = document.createElement("img");
      img.src = ad.image;
      img.alt = ad.text || "تبلیغ";
      img.loading = "lazy";
      img.style.cssText = "max-width:100%;height:auto;border-radius:6px;display:block";
      body.append(img);
    }
    if (ad.text) {
      const text = document.createElement("div");
      text.textContent = ad.text; // textContent: ad text can never inject HTML
      body.append(text);
    }
    box.append(label, body, close);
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
          document.title = document.title + " | " + (data.ad.label || "تبلیغ") + ": " + (data.ad.text || "");
          const t = document.createElement("p");
          t.textContent = (data.ad.label || "تبلیغ") + ": " + (data.ad.text || "");
          t.style.cssText = "color:#8a6d00;font-size:13px;margin:4px 0";
          slot.replaceChildren(t);
          return;
        }
        render(slot, place, data.ad);
      })
      .catch(() => { /* no ad is a fine outcome */ });
  });
})();
