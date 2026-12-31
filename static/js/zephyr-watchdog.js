(function () {
  "use strict";
  if (window.__ZEPHYR_WATCHDOG_ACTIVE__) return;
  window.__ZEPHYR_WATCHDOG_ACTIVE__ = true;

  var REPORT_ENDPOINT = "/api/telemetry/report";
  var MAX_REPORTS_PER_SESSION = 5;
  var sentCount = 0;
  var sentFingerprints = new Set();
  var nativeFetch = window.fetch ? window.fetch.bind(window) : null;

  var IGNORED_ANALYTICS_HOSTS = [
    "google-analytics.com",
    "analytics.google.com",
    "googletagmanager.com",
    "stats.g.doubleclick.net",
    "connect.facebook.net",
    "analytics.tiktok.com",
    "bat.bing.com"
  ];

  function isIgnoredThirdPartyAnalytics(str) {
    if (!str) return false;
    var low = String(str).toLowerCase();
    for (var i = 0; i < IGNORED_ANALYTICS_HOSTS.length; i++) {
      if (low.indexOf(IGNORED_ANALYTICS_HOSTS[i]) !== -1) return true;
    }
    if (low.indexOf("/g/collect") !== -1 || low.indexOf("gtag/js") !== -1) return true;
    return false;
  }

  function scrubText(str) {
    if (!str) return "";
    return String(str)
      .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, "[REDACTED_EMAIL]")
      .replace(/Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi, "Bearer [REDACTED]")
      .replace(/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, "[REDACTED_JWT]")
      .slice(0, 1200);
  }

  function normalizePath(urlStr) {
    try {
      var u = new URL(urlStr, window.location.origin);
      return u.pathname
        .replace(/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/g, ":uuid")
        .replace(/\/store\/@[A-Za-z0-9._-]+/g, "/store/@:handle")
        .replace(/\/\d+(?=\/|$)/g, "/:id");
    } catch (_) {
      return window.location.pathname || "/";
    }
  }

  function detectTheme() {
    var body = document.body;
    var root = document.documentElement;
    if (!body) return "unknown";
    if (body.classList.contains("light-theme") || root.getAttribute("data-theme") === "light") return "light";
    if (body.classList.contains("dark-theme") || root.getAttribute("data-theme") === "dark") return "dark";
    return "default";
  }

  function hasActiveSessionHint() {
    try {
      for (var i = 0; i < localStorage.length; i++) {
        var k = localStorage.key(i) || "";
        if (k.indexOf("auth-token") !== -1 || k.indexOf("supabase") !== -1 || k.indexOf("zephyr_user") !== -1) {
          var v = localStorage.getItem(k);
          if (v && v.length > 20) return true;
        }
      }
    } catch (_) {}
    var p = window.location.pathname || "";
    return p.indexOf("/dashboard") === 0 || p.indexOf("/branding") === 0 || p.indexOf("/analytics") === 0;
  }

  function sendReport(payload) {
    if (sentCount >= MAX_REPORTS_PER_SESSION) return;
    var key = [payload.category, payload.endpoint || payload.page, payload.status_code || 0, (payload.message || "").slice(0, 80)].join("|");
    if (sentFingerprints.has(key)) return;
    sentFingerprints.add(key);
    sentCount += 1;

    var body = JSON.stringify({
      category: payload.category,
      page: normalizePath(window.location.href),
      endpoint: payload.endpoint ? normalizePath(payload.endpoint) : null,
      status_code: payload.status_code || null,
      message: scrubText(payload.message || "Unknown client issue"),
      details: scrubText(payload.details || ""),
      viewport: window.innerWidth + "x" + window.innerHeight,
      theme: detectTheme(),
      source: "browser_watchdog"
    });

    try {
      if (navigator.sendBeacon) {
        var blob = new Blob([body], { type: "application/json" });
        if (navigator.sendBeacon(REPORT_ENDPOINT, blob)) return;
      }
    } catch (_) {}

    if (nativeFetch) {
      nativeFetch(REPORT_ENDPOINT, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: body,
        keepalive: true
      }).catch(function () {});
    }
  }

  // 1. Uncaught JS runtime errors & broken script/CSS loads
  window.addEventListener("error", function (event) {
    if (!event) return;
    var target = event.target;
    if (target && target !== window && (target.tagName === "SCRIPT" || target.tagName === "LINK" || target.tagName === "IMG")) {
      var assetUrl = target.src || target.href || "";
      if (isIgnoredThirdPartyAnalytics(assetUrl)) return;
      if (target.tagName !== "IMG" && assetUrl.indexOf(window.location.origin) === 0) {
        sendReport({
          category: "broken_asset",
          endpoint: assetUrl,
          message: "Failed to load " + target.tagName + ": " + normalizePath(assetUrl),
          details: "Page: " + normalizePath(window.location.href)
        });
      }
      return;
    }
    var msg = event.message || "Uncaught script error";
    if (msg === "Script error." && !event.filename) return;
    if (isIgnoredThirdPartyAnalytics(event.filename || "") || isIgnoredThirdPartyAnalytics(msg)) return;
    sendReport({
      category: "js_runtime_error",
      message: msg,
      details: (event.filename ? normalizePath(event.filename) + ":" + event.lineno + ":" + event.colno + "\n" : "") +
        (event.error && event.error.stack ? event.error.stack : "")
    });
  }, true);

  // 2. Unhandled Promise rejections
  window.addEventListener("unhandledrejection", function (event) {
    var reason = event && event.reason;
    var msg = (reason && (reason.message || String(reason))) || "Unhandled promise rejection";
    if (msg.indexOf("AbortError") !== -1 || msg.indexOf("ERR_ABORTED") !== -1) return;
    if (isIgnoredThirdPartyAnalytics(msg) || isIgnoredThirdPartyAnalytics(reason && reason.stack)) return;
    sendReport({
      category: "js_unhandled_rejection",
      message: msg,
      details: reason && reason.stack ? reason.stack : msg
    });
  });

  // 3. Same-origin /api/ fetch monitor (500+ crashes & authenticated 403 regressions)
  if (nativeFetch) {
    window.fetch = function (input, init) {
      var urlStr = typeof input === "string" ? input : (input && input.url) || "";
      if (isIgnoredThirdPartyAnalytics(urlStr)) {
        return nativeFetch(input, init);
      }
      var isSameOriginApi = false;
      try {
        var parsed = new URL(urlStr, window.location.origin);
        isSameOriginApi =
          parsed.origin === window.location.origin &&
          parsed.pathname.indexOf("/api/") === 0 &&
          parsed.pathname !== REPORT_ENDPOINT &&
          parsed.pathname !== "/api/health";
      } catch (_) {}

      return nativeFetch(input, init).then(
        function (response) {
          if (isSameOriginApi) {
            var status = response.status;
            var authRegression = status === 403 && hasActiveSessionHint();
            if (status >= 500 || authRegression) {
              response.clone().text().then(function (txt) {
                sendReport({
                  category: status >= 500 ? "api_500_fetch" : "api_403_auth_regression",
                  endpoint: urlStr,
                  status_code: status,
                  message: "HTTP " + status + " on " + normalizePath(urlStr) + ": " + (txt || "").slice(0, 200),
                  details: txt || "Empty response body"
                });
              }).catch(function () {
                sendReport({
                  category: status >= 500 ? "api_500_fetch" : "api_403_auth_regression",
                  endpoint: urlStr,
                  status_code: status,
                  message: "HTTP " + status + " on " + normalizePath(urlStr)
                });
              });
            }
          }
          return response;
        },
        function (err) {
          if (isSameOriginApi && navigator.onLine !== false && (!err || err.name !== "AbortError")) {
            sendReport({
              category: "api_network_failure",
              endpoint: urlStr,
              message: "Network failure calling " + normalizePath(urlStr) + ": " + (err && err.message ? err.message : "Failed to fetch"),
              details: err && err.stack ? err.stack : ""
            });
          }
          throw err;
        }
      );
    };
  }

  // 4. Same-origin /api/ XMLHttpRequest monitor (uploads & legacy requests)
  if (window.XMLHttpRequest) {
    var origOpen = XMLHttpRequest.prototype.open;
    var origSend = XMLHttpRequest.prototype.send;
    XMLHttpRequest.prototype.open = function (method, url) {
      this.__zephyrUrl = typeof url === "string" ? url : "";
      return origOpen.apply(this, arguments);
    };
    XMLHttpRequest.prototype.send = function () {
      var xhr = this;
      xhr.addEventListener("loadend", function () {
        var u = xhr.__zephyrUrl || "";
        if (u.indexOf("/api/") === -1 || u.indexOf(REPORT_ENDPOINT) !== -1) return;
        if (xhr.status >= 500) {
          sendReport({
            category: "api_500_xhr",
            endpoint: u,
            status_code: xhr.status,
            message: "XHR HTTP " + xhr.status + " on " + normalizePath(u),
            details: typeof xhr.responseText === "string" ? xhr.responseText.slice(0, 500) : ""
          });
        }
      });
      return origSend.apply(this, arguments);
    };
  }

  // 5. Auth redirect & OAuth configuration error watcher (ignores user-expired links like otp_expired)
  function checkAuthUrlErrors() {
    var combined = (window.location.hash || "") + "&" + (window.location.search || "");
    if (combined.indexOf("error=") === -1) return;
    var normalized = combined.replace(/#/g, "&").replace(/\?/g, "&");
    var params = new URLSearchParams(normalized);
    var err = params.get("error");
    var errCode = params.get("error_code") || "";
    var desc = params.get("error_description") || "";
    if (!err || errCode === "otp_expired" || err === "access_denied") return;
    sendReport({
      category: "auth_oauth_error",
      message: "Auth redirect error (" + err + "/" + errCode + "): " + desc,
      details: "Error: " + err + "\nCode: " + errCode + "\nDescription: " + desc
    });
  }

  // 6. Universal UI contrast detector (catches white-on-white inputs or dark-on-dark nav dropdowns)
  function parseRgba(colorStr) {
    if (!colorStr || colorStr === "transparent") return [0, 0, 0, 0];
    var m = colorStr.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?\)/);
    if (!m) return null;
    return [parseInt(m[1], 10), parseInt(m[2], 10), parseInt(m[3], 10), m[4] !== undefined ? parseFloat(m[4]) : 1];
  }

  function getEffectiveBackground(el) {
    var cur = el;
    while (cur && cur.nodeType === 1) {
      var cs = window.getComputedStyle(cur);
      if (cs.backgroundImage && cs.backgroundImage !== "none") return null;
      if ((cs.backdropFilter && cs.backdropFilter !== "none") || (cs.webkitBackdropFilter && cs.webkitBackdropFilter !== "none")) return null;
      var bgStr = cs.backgroundColor;
      if (bgStr && bgStr !== "transparent") {
        var rgba = parseRgba(bgStr);
        if (!rgba) return null; // Skip unsupported CSS color spaces (e.g. oklch(), color())
        if (rgba[3] > 0.35) return rgba;
      }
      cur = cur.parentElement;
    }
    return [255, 255, 255, 1];
  }

  function relativeLuminance(rgb) {
    var vals = [rgb[0], rgb[1], rgb[2]].map(function (c) {
      var s = c / 255;
      return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
    });
    return 0.2126 * vals[0] + 0.7152 * vals[1] + 0.0722 * vals[2];
  }

  function contrastRatio(fg, bg) {
    var l1 = relativeLuminance(fg);
    var l2 = relativeLuminance(bg);
    return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
  }

  function describeElement(el) {
    var tag = el.tagName.toLowerCase();
    var id = el.id ? "#" + el.id : "";
    var name = el.getAttribute("name") ? '[name="' + el.getAttribute("name") + '"]' : "";
    var cls = typeof el.className === "string" && el.className.trim()
      ? "." + el.className.trim().split(/\s+/).slice(0, 2).join(".")
      : "";
    return tag + id + name + cls;
  }

  function auditElementContrast(el) {
    if (!el || el.disabled) return;
    var style = window.getComputedStyle(el);
    if (style.display === "none" || style.visibility === "hidden" || parseFloat(style.opacity) < 0.2) return;
    var rect = el.getBoundingClientRect();
    if (rect.width < 20 || rect.height < 14) return;
    if (el.tagName === "INPUT" && ["hidden", "checkbox", "radio", "range", "file", "color"].indexOf(el.type) !== -1) return;

    var hasVisibleContent =
      ((el.textContent || "").trim().length > 0) ||
      (typeof el.value === "string" && el.value.trim().length > 0) ||
      ((el.getAttribute("placeholder") || "").trim().length > 0);
    if (!hasVisibleContent) return;

    var fg = parseRgba(style.webkitTextFillColor || style.color) || parseRgba(style.color);
    var bg = getEffectiveBackground(el);
    if (!fg || !bg || fg[3] < 0.2) return;

    var ratio = contrastRatio(fg, bg);
    if (ratio < 2.0) {
      sendReport({
        category: "ui_contrast_bug",
        message: "Unreadable contrast (" + ratio.toFixed(2) + ":1) on " + describeElement(el),
        details: "Element: " + describeElement(el) +
          "\nForeground: rgba(" + fg.join(",") + ")" +
          "\nEffective Background: rgba(" + bg.join(",") + ")" +
          "\nTheme: " + detectTheme()
      });
    }
  }

  function runContrastAudit() {
    var nodes = document.querySelectorAll("input, textarea, select");
    for (var i = 0; i < nodes.length && i < 120; i++) {
      auditElementContrast(nodes[i]);
    }
  }

  // 7. Stuck loader / dead UI banner detector
  function runStuckLoaderAudit() {
    var stuckRegex = /^(loading\s+[\w\s]+\.{2,3}|checking\s+[\w\s]+\.{2,3}|could not load\s+[\w\s]+)/i;
    var nodes = document.querySelectorAll("div, p, span, td");
    for (var i = 0; i < nodes.length && i < 400; i++) {
      var el = nodes[i];
      if (el.children.length > 0) continue;
      var txt = (el.textContent || "").trim();
      if (!txt || txt.length > 90) continue;
      var style = window.getComputedStyle(el);
      if (style.display === "none" || style.visibility === "hidden") continue;
      var rect = el.getBoundingClientRect();
      if (rect.width === 0 || rect.height === 0) continue;
      if (stuckRegex.test(txt)) {
        sendReport({
          category: "ui_stuck_loader",
          message: "Stuck UI state after load: \"" + txt + "\"",
          details: "Element: " + describeElement(el) + "\nText: " + txt
        });
        break;
      }
    }
  }

  window.addEventListener("DOMContentLoaded", function () {
    checkAuthUrlErrors();
    setTimeout(runContrastAudit, 2500);
    setTimeout(runStuckLoaderAudit, 18000);
  });

  document.addEventListener("focusin", function (e) {
    if (e.target && /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName)) {
      auditElementContrast(e.target);
    }
  });
})();