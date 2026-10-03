/* ============================================================
   OWASP Labs — cinematic FX layer (vanilla JS, no deps).
   Progressive enhancement: everything here is decoration; the
   pages work fully without it. Fully disabled under
   prefers-reduced-motion. Reads the app's palette from CSS vars
   (--a1/--a2 RGB triplets) so it matches each lab's neon duo.
   ============================================================ */
(function () {
  "use strict";
  var reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var root = document.documentElement;
  var cs = getComputedStyle(root);
  var A1 = (cs.getPropertyValue("--a1") || "255,46,136").trim();
  var A2 = (cs.getPropertyValue("--a2") || "0,240,255").trim();

  /* ---------- 1. text scramble / decode ---------- */
  var GLYPHS = "!<>-_\\/[]{}=+*^?#$%01ABCDEFXY";
  function scramble(el, dur) {
    var text = el.getAttribute("data-fx-text");
    if (text === null) { text = el.textContent; el.setAttribute("data-fx-text", text); }
    var start = performance.now();
    function pick() { return GLYPHS[(Math.random() * GLYPHS.length) | 0]; }
    function frame(now) {
      var p = Math.min(1, (now - start) / dur);
      var out = "", i, c;
      for (i = 0; i < text.length; i++) {
        c = text[i];
        // keep spaces & any non-ASCII (emoji/icons) intact
        if (c === " " || c.charCodeAt(0) > 127) { out += c; continue; }
        out += (i / text.length) < p ? c : pick();
      }
      el.textContent = out;
      if (p < 1) requestAnimationFrame(frame); else el.textContent = text;
    }
    requestAnimationFrame(frame);
  }
  function runScramble() {
    var targets = [];
    var brand = document.querySelector(".brand");
    if (brand && brand.children.length === 0) targets.push([brand, 900]);
    var h1 = document.querySelector("main h1, .container h1");
    if (h1 && h1.children.length === 0) targets.push([h1, 750]);
    document.querySelectorAll("[data-scramble]").forEach(function (el) {
      if (el.children.length === 0) targets.push([el, 700]);
    });
    targets.forEach(function (t, i) {
      setTimeout(function () { scramble(t[0], t[1]); }, 120 + i * 130);
    });
  }

  /* ---------- 2. scroll reveal ---------- */
  function runReveal() {
    var sel = ".card,.panel,.vuln,.learncard,.labcol,.learnsec,.callout,.scorecard,.flag,.diagram,table";
    var els = Array.prototype.slice.call(document.querySelectorAll(sel));
    if (!("IntersectionObserver" in window) || !els.length) return;
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (e.isIntersecting) { e.target.classList.add("fx-in"); io.unobserve(e.target); }
      });
    }, { threshold: 0.06, rootMargin: "0px 0px -36px 0px" });
    els.forEach(function (el, i) {
      el.classList.add("fx-reveal");
      el.style.transitionDelay = (Math.min(i, 8) * 45) + "ms";
      io.observe(el);
    });
  }

  /* ---------- 3. ambient particle canvas ---------- */
  function runParticles() {
    var cv = document.createElement("canvas");
    cv.className = "fx-canvas";
    document.body.appendChild(cv);
    var ctx = cv.getContext("2d");
    var w, h, parts, raf = 0, running = true;
    function size() {
      w = cv.width = innerWidth; h = cv.height = innerHeight;
      var n = Math.min(70, Math.round(w / 22));
      parts = [];
      for (var i = 0; i < n; i++) {
        parts.push({
          x: Math.random() * w, y: Math.random() * h,
          r: Math.random() * 1.8 + 0.4,
          vy: Math.random() * 0.5 + 0.15,
          vx: (Math.random() - 0.5) * 0.25,
          a: Math.random() * 0.4 + 0.15,
          c: Math.random() > 0.5 ? A1 : A2
        });
      }
    }
    function draw() {
      ctx.clearRect(0, 0, w, h);
      for (var i = 0; i < parts.length; i++) {
        var p = parts[i];
        p.y += p.vy; p.x += p.vx;
        if (p.y > h + 4) { p.y = -4; p.x = Math.random() * w; }
        if (p.x < -4) p.x = w + 4; else if (p.x > w + 4) p.x = -4;
        ctx.beginPath();
        ctx.arc(p.x, p.y, p.r, 0, 6.283);
        ctx.fillStyle = "rgba(" + p.c + "," + p.a + ")";
        ctx.shadowBlur = 8; ctx.shadowColor = "rgba(" + p.c + ",0.7)";
        ctx.fill();
      }
      if (running) raf = requestAnimationFrame(draw);
    }
    size();
    draw();
    addEventListener("resize", size, { passive: true });
    document.addEventListener("visibilitychange", function () {
      running = !document.hidden;
      if (running) { raf = requestAnimationFrame(draw); } else { cancelAnimationFrame(raf); }
    });
  }

  /* ---------- 4. cursor neon glow (desktop pointers only) ---------- */
  function runCursor() {
    if (!window.matchMedia("(pointer:fine)").matches) return;
    var g = document.createElement("div");
    g.className = "fx-cursor";
    document.body.appendChild(g);
    var x = innerWidth / 2, y = innerHeight / 2, tx = x, ty = y;
    addEventListener("mousemove", function (e) { tx = e.clientX; ty = e.clientY; }, { passive: true });
    (function loop() {
      x += (tx - x) * 0.18; y += (ty - y) * 0.18;
      g.style.transform = "translate(" + x + "px," + y + "px)";
      requestAnimationFrame(loop);
    })();
  }

  function boot() {
    runScramble();
    runReveal();
    if (!reduce) { runParticles(); runCursor(); }
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else { boot(); }
})();
