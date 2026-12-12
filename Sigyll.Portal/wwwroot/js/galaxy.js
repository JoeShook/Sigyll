// (c) 2026 Joseph Shook. All rights reserved.
// Authors: Joseph Shook   JoeShook@Gmail.com
//                         Joseph.Shook@Surescripts.com
// See LICENSE in the project root for license information.

// The portal landing galaxy: a trust anchor at the core, intermediate CAs in orbit,
// and certificate families as arms. Colors match the swatches in Home.razor.css.
(function () {
    var PALETTE = {
        direct: { dark: [240, 194, 122], light: [154, 104, 24] },
        udap: { dark: [79, 214, 204], light: [14, 122, 116] },
        mtls: { dark: [176, 156, 255], light: [90, 62, 184] },
        tls: { dark: [120, 176, 255], light: [28, 90, 176] },
        acme: { dark: [255, 146, 92], light: [176, 72, 24] },
        did: { dark: [240, 130, 180], light: [168, 48, 104] },
        tefca: { dark: [102, 214, 160], light: [18, 122, 78] },
        pqc: { dark: [214, 224, 244], light: [70, 86, 120] }
    };

    var GEOMETRY = [
        { id: "tls", name: "TLS", angle: -2.55, spread: 0.36, leaves: 14, accent: false, radius: 1 },
        { id: "acme", name: "ACME", angle: -1.7, spread: 0.32, leaves: 12, accent: false, radius: 1.02 },
        { id: "mtls", name: "mTLS", angle: -0.85, spread: 0.34, leaves: 13, accent: false, radius: 0.98 },
        { id: "did", name: "DID", angle: 0.05, spread: 0.32, leaves: 12, accent: false, radius: 1 },
        { id: "direct", name: "Direct", angle: 0.95, spread: 0.34, leaves: 13, accent: false, radius: 0.98 },
        { id: "udap", name: "UDAP", angle: 1.85, spread: 0.32, leaves: 12, accent: false, radius: 1 },
        { id: "tefca", name: "TEFCA", angle: 2.45, spread: 0.24, leaves: 8, accent: true, radius: 0.72 },
        { id: "pqc", name: "Post-quantum", angle: 3.05, spread: 0.26, leaves: 9, accent: true, radius: 1.08 }
    ];

    function boot() {
        document.querySelectorAll("[data-galaxy]").forEach(function (root) {
            if (root.__galaxy) return;
            if (!root.querySelector("[data-galaxy-canvas]")) return;
            root.__galaxy = mount(root);
        });
    }

    function mount(root) {
        var canvas = root.querySelector("[data-galaxy-canvas]");
        var stage = root.querySelector(".hero-stage") || canvas.parentElement;
        var ctx = canvas.getContext("2d", { alpha: false });
        if (!ctx) return { stop: function () { } };

        var ac = new AbortController();
        var signal = ac.signal;
        var stopped = false;
        var raf = 0;
        var last = 0;
        var time = 0;
        var reduced = false;
        var dark = true;
        var compact = false;
        var viewW = 1;
        var viewH = 1;
        var cx = 0;
        var cy = 0;
        var baseR = 100;
        var families = [];
        var clusters = [];
        var dust = [];
        var particles = [];
        var motes = [];
        var sprites = new Map();
        var hoverId = null;
        var focusId = null;
        var shown = undefined;
        var resizeObserver = new ResizeObserver(function () { resize(); paint(performance.now(), 0); });

        function rng(seed) {
            var a = seed >>> 0;
            return function () {
                a = (a + 0x6d2b79f5) | 0;
                var t = Math.imul(a ^ (a >>> 15), 1 | a);
                t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
                return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
            };
        }

        function hash(text) {
            var h = 2166136261;
            for (var i = 0; i < text.length; i++) {
                h ^= text.charCodeAt(i);
                h = Math.imul(h, 16777619);
            }
            return h >>> 0;
        }

        function readDark() {
            // Fluent sets data-theme on body when the toggle runs. Until that hydrates, theme-preload's
            // color-scheme on the document element is what the first paint used.
            var theme = document.body && document.body.dataset.theme;
            if (theme === "light" || theme === "system-light") return false;
            if (theme === "dark" || theme === "system-dark") return true;
            var scheme = (getComputedStyle(document.documentElement).colorScheme || "").toLowerCase();
            if (scheme.indexOf("light") === 0) return false;
            if (scheme.indexOf("dark") === 0) return true;
            return window.matchMedia("(prefers-color-scheme: dark)").matches;
        }

        function colorOf(id) {
            var entry = PALETTE[id] || { dark: [200, 210, 230], light: [60, 72, 96] };
            return dark ? entry.dark : entry.light;
        }

        function build() {
            families = GEOMETRY.map(function (geo) {
                var count = compact ? Math.max(4, Math.round(geo.leaves * 0.5)) : geo.leaves;
                var rand = rng(hash(geo.id));
                var nodes = [];
                for (var i = 0; i < count; i++) {
                    var t = count === 1 ? 0.7 : i / (count - 1);
                    nodes.push({
                        t: 0.2 + t * 0.8,
                        jitterA: (rand() - 0.5) * (geo.accent ? 0.1 : 0.16),
                        jitterR: (rand() - 0.5) * 0.05,
                        size: (i % 5 === 0 ? 2.15 : 0.95) + rand() * 1.15,
                        phase: rand() * Math.PI * 2
                    });
                }
                return {
                    id: geo.id,
                    name: geo.name,
                    angle: geo.angle,
                    spread: geo.spread,
                    accent: geo.accent,
                    radius: geo.radius,
                    nodes: nodes
                };
            });

            clusters = [];
            for (var c = 0; c < 3; c++) {
                var cr = rng(900 + c);
                var members = [];
                var n = compact ? 4 : 7;
                for (var k = 0; k < n; k++) {
                    members.push({
                        a: cr() * Math.PI * 2,
                        d: 7 + cr() * (compact ? 12 : 20),
                        size: 0.7 + cr() * 1.35,
                        phase: cr() * Math.PI * 2
                    });
                }
                clusters.push({ base: -1.05 + c * (Math.PI * 2 / 3), members: members, x: 0, y: 0 });
            }

            var dustRand = rng(42);
            var dustN = compact ? 42 : 120;
            dust = [];
            for (var d = 0; d < dustN; d++) {
                dust.push({
                    u: dustRand(),
                    v: dustRand(),
                    size: dustRand() < 0.07 ? 1.7 : 0.45 + dustRand() * 0.75,
                    phase: dustRand() * Math.PI * 2,
                    alpha: 0.12 + dustRand() * 0.4
                });
            }

            var particleRand = rng(7);
            particles = [];
            families.forEach(function (fam) {
                var per = compact ? 2 : (fam.accent ? 3 : 5);
                for (var p = 0; p < per; p++) {
                    particles.push({
                        fam: fam,
                        seg: Math.floor(particleRand() * 6),
                        u: particleRand(),
                        dir: p % 2 === 0 ? 1 : -1,
                        speed: 0.11 + particleRand() * 0.16,
                        size: 1.15 + particleRand() * 1.05
                    });
                }
            });

            var moteRand = rng(99);
            motes = [];
            var moteN = compact ? 6 : 11;
            for (var m = 0; m < moteN; m++) {
                motes.push({
                    ang: moteRand() * Math.PI * 2,
                    r: 0.12 + moteRand() * 0.16,
                    speed: 0.15 + moteRand() * 0.25,
                    size: 0.7 + moteRand() * 0.8,
                    dir: m % 2 === 0 ? 1 : -1
                });
            }
            sprites.clear();
        }

        function resize() {
            var rect = stage.getBoundingClientRect();
            var w = Math.max(1, rect.width);
            var h = Math.max(1, rect.height);
            var dpr = Math.min(2, window.devicePixelRatio || 1);
            var bw = Math.round(w * dpr);
            var bh = Math.round(h * dpr);
            if (canvas.width !== bw || canvas.height !== bh) {
                canvas.width = bw;
                canvas.height = bh;
            }
            // The width attribute is the bitmap size. Keep the layout size on the stage, or the
            // canvas collapses to that bitmap on a narrow flex column.
            canvas.style.width = "100%";
            canvas.style.height = "100%";
            ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
            viewW = w;
            viewH = h;
            var nextCompact = w < 720;
            if (nextCompact !== compact || families.length === 0) {
                compact = nextCompact;
                build();
            }
        }

        function layout() {
            var spin = reduced ? 0 : time * 0.02;
            cx = compact ? viewW * 0.5 : viewW * 0.64;
            cy = viewH * 0.5;
            var room = Math.min(cx, viewW - cx, cy, viewH - cy);
            baseR = Math.min(Math.min(viewW, viewH) * (compact ? 0.38 : 0.42), room * 0.98);

            families.forEach(function (fam) {
                var col = colorOf(fam.id);
                fam.color = col;
                fam.nodes.forEach(function (node) {
                    var ang = fam.angle + (node.t - 0.2) * fam.spread + node.jitterA + spin;
                    var r = baseR * fam.radius * (node.t + node.jitterR);
                    node.ang = ang;
                    node.x = cx + Math.cos(ang) * r;
                    node.y = cy + Math.sin(ang) * r * 0.84;
                });
            });

            clusters.forEach(function (cluster) {
                var ang = cluster.base + (reduced ? 0 : time * 0.05);
                cluster.x = cx + Math.cos(ang) * baseR * 0.28;
                cluster.y = cy + Math.sin(ang) * baseR * 0.28 * 0.84;
                cluster.members.forEach(function (member) {
                    var ma = member.a + (reduced ? 0 : time * 0.15);
                    member.x = cluster.x + Math.cos(ma) * member.d;
                    member.y = cluster.y + Math.sin(ma) * member.d;
                });
            });
        }

        function activeId() {
            return focusId || hoverId;
        }

        // Every family stays drawn. Focus only thickens one arm; it does not hide the others.
        function armAlpha() {
            return 1;
        }

        function nearestCluster(node) {
            var best = clusters[0];
            var bestD = Infinity;
            clusters.forEach(function (cluster) {
                var dx = cluster.x - node.x;
                var dy = cluster.y - node.y;
                var d = dx * dx + dy * dy;
                if (d < bestD) {
                    bestD = d;
                    best = cluster;
                }
            });
            return best;
        }

        function pathOf(fam) {
            var inner = fam.nodes[0];
            var cluster = nearestCluster(inner);
            var points = [{ x: cx, y: cy }, { x: cluster.x, y: cluster.y }];
            fam.nodes.forEach(function (node) { points.push({ x: node.x, y: node.y }); });
            return points;
        }

        function sprite(rgb) {
            var key = rgb.join(",") + (dark ? "d" : "l");
            var cached = sprites.get(key);
            if (cached) return cached;
            var size = 64;
            var c = document.createElement("canvas");
            c.width = size;
            c.height = size;
            var g = c.getContext("2d");
            var mid = size / 2;
            var grad = g.createRadialGradient(mid, mid, 0, mid, mid, mid);
            var hot = dark
                ? [255, 252, 245]
                : rgb.map(function (v) { return Math.min(255, v + 90); });
            grad.addColorStop(0, "rgba(" + hot.join(",") + ",1)");
            grad.addColorStop(0.18, "rgba(" + rgb.join(",") + ",0.95)");
            grad.addColorStop(0.42, "rgba(" + rgb.join(",") + "," + (dark ? "0.35" : "0.28") + ")");
            grad.addColorStop(1, "rgba(" + rgb.join(",") + ",0)");
            g.fillStyle = grad;
            g.fillRect(0, 0, size, size);
            sprites.set(key, c);
            return c;
        }

        function drawStar(x, y, size, rgb, alpha) {
            if (alpha <= 0.01) return;
            var img = sprite(rgb);
            var d = Math.max(4, size * (dark ? 11 : 8));
            ctx.globalAlpha = alpha;
            ctx.drawImage(img, x - d / 2, y - d / 2, d, d);
            ctx.globalAlpha = 1;
        }

        function strokeSmooth(points, rgb, alpha, width) {
            if (points.length < 2 || alpha <= 0.01) return;
            ctx.beginPath();
            ctx.moveTo(points[0].x, points[0].y);
            for (var i = 1; i < points.length - 1; i++) {
                var mx = (points[i].x + points[i + 1].x) / 2;
                var my = (points[i].y + points[i + 1].y) / 2;
                ctx.quadraticCurveTo(points[i].x, points[i].y, mx, my);
            }
            var lastPoint = points[points.length - 1];
            ctx.lineTo(lastPoint.x, lastPoint.y);
            ctx.strokeStyle = "rgba(" + rgb.join(",") + "," + alpha + ")";
            ctx.lineWidth = width;
            ctx.lineCap = "round";
            ctx.lineJoin = "round";
            ctx.stroke();
        }

        function advance(particle, path, dt) {
            var segs = path.length - 1;
            if (segs < 1) return null;
            particle.seg = ((particle.seg % segs) + segs) % segs;
            if (!reduced) particle.u += particle.dir * particle.speed * dt;
            while (particle.u > 1) {
                particle.u -= 1;
                particle.seg = (particle.seg + 1) % segs;
            }
            while (particle.u < 0) {
                particle.u += 1;
                particle.seg = (particle.seg - 1 + segs) % segs;
            }
            var a = path[particle.seg];
            var b = path[particle.seg + 1];
            return {
                x: a.x + (b.x - a.x) * particle.u,
                y: a.y + (b.y - a.y) * particle.u
            };
        }

        function hit(x, y) {
            var best = null;
            var bestD = compact ? 28 : 34;
            families.forEach(function (fam) {
                for (var i = 0; i < fam.nodes.length; i++) {
                    var node = fam.nodes[i];
                    var d = Math.hypot(node.x - x, node.y - y);
                    if (d < bestD) {
                        bestD = d;
                        best = fam.id;
                    }
                    if (i > 0) {
                        var prev = fam.nodes[i - 1];
                        var seg = distToSeg(x, y, prev.x, prev.y, node.x, node.y);
                        if (seg < bestD * 0.72) {
                            bestD = seg;
                            best = fam.id;
                        }
                    }
                }
            });
            return best;
        }

        function distToSeg(px, py, ax, ay, bx, by) {
            var dx = bx - ax;
            var dy = by - ay;
            var l2 = dx * dx + dy * dy || 1;
            var t = Math.max(0, Math.min(1, ((px - ax) * dx + (py - ay) * dy) / l2));
            return Math.hypot(px - (ax + t * dx), py - (ay + t * dy));
        }

        function drawLabel(fam, emphasized) {
            var node = fam.nodes[fam.nodes.length - 1];
            var cos = Math.cos(node.ang);
            var sin = Math.sin(node.ang);
            var x = node.x + cos * (compact ? 12 : 16);
            var y = node.y + sin * (compact ? 12 : 16);
            ctx.font = (emphasized ? "700 " : "600 ") + (compact ? "11px " : "13px ")
                + "'Segoe UI Variable', 'Segoe UI', system-ui, sans-serif";
            ctx.textAlign = cos > 0.25 ? "left" : cos < -0.25 ? "right" : "center";
            ctx.textBaseline = "middle";
            var width = ctx.measureText(fam.name).width;
            if (ctx.textAlign === "left" && x + width > viewW - 8) x = viewW - 8 - width;
            if (ctx.textAlign === "right" && x - width < 8) x = 8 + width;
            // The headline occupies the left of a wide hero. A name that would land on it is
            // already in the chip row; the arm itself stays drawn.
            if (!compact) {
                var leftEdge = ctx.textAlign === "right" ? x - width
                    : ctx.textAlign === "center" ? x - width / 2 : x;
                if (leftEdge < viewW * 0.46) return;
            }
            y = Math.max(12, Math.min(viewH - 12, y));
            ctx.lineWidth = 4;
            ctx.strokeStyle = dark ? "rgba(7,11,18,0.9)" : "rgba(244,247,251,0.94)";
            ctx.strokeText(fam.name, x, y);
            ctx.fillStyle = emphasized
                ? (dark ? "#ffffff" : "#0c1828")
                : (dark ? "#f4f7fb" : "#172033");
            ctx.fillText(fam.name, x, y);
        }

        function paint(now, dt) {
            if (stopped || !canvas.isConnected) {
                stop();
                return;
            }
            dark = readDark();
            if (!reduced) time += dt;
            layout();

            var bg = dark ? "#070b12" : "#f4f7fb";
            ctx.fillStyle = bg;
            ctx.fillRect(0, 0, viewW, viewH);

            var pool = ctx.createRadialGradient(cx, cy, 0, cx, cy, baseR * 1.55);
            if (dark) {
                pool.addColorStop(0, "rgba(64, 92, 150, 0.32)");
                pool.addColorStop(0.42, "rgba(24, 36, 68, 0.18)");
                pool.addColorStop(1, "rgba(0,0,0,0)");
            } else {
                pool.addColorStop(0, "rgba(255,255,255,0.95)");
                pool.addColorStop(0.4, "rgba(186, 206, 234, 0.45)");
                pool.addColorStop(1, "rgba(244,247,251,0)");
            }
            ctx.fillStyle = pool;
            ctx.fillRect(0, 0, viewW, viewH);

            ctx.save();
            ctx.translate(cx, cy);
            ctx.rotate(-0.45 + (reduced ? 0 : time * 0.012));
            ctx.fillStyle = dark ? "rgba(150, 176, 220, 0.05)" : "rgba(36, 64, 120, 0.06)";
            ctx.beginPath();
            ctx.ellipse(0, 0, baseR * 1.2, baseR * 0.26, 0, 0, Math.PI * 2);
            ctx.fill();
            ctx.restore();

            var dustRgb = dark ? [232, 238, 248] : [36, 56, 92];
            dust.forEach(function (star) {
                var twinkle = reduced ? 1 : 0.72 + 0.28 * Math.sin(time * 1.3 + star.phase);
                drawStar(star.u * viewW, star.v * viewH, star.size, dustRgb, star.alpha * twinkle * (dark ? 0.85 : 0.55));
            });

            var clusterRgb = dark ? [186, 204, 232] : [48, 70, 110];
            var clusterAlpha = 0.85;
            clusters.forEach(function (cluster) {
                strokeSmooth([{ x: cx, y: cy }, { x: cluster.x, y: cluster.y }], clusterRgb, dark ? 0.28 : 0.22, 1.1);
                cluster.members.forEach(function (member) {
                    drawStar(member.x, member.y, member.size, clusterRgb, clusterAlpha);
                });
                drawStar(cluster.x, cluster.y, 2.4, dark ? [255, 244, 220] : [40, 64, 120], clusterAlpha);
            });

            families.forEach(function (fam) {
                var alpha = armAlpha(fam.id);
                var points = pathOf(fam);
                var width = (fam.accent ? 1.15 : 1.45) + (activeId() === fam.id ? 0.85 : 0);
                strokeSmooth(points, fam.color, (dark ? 0.55 : 0.7) * alpha, width);
                fam.nodes.forEach(function (node) {
                    var twinkle = reduced ? 1 : 0.82 + 0.18 * Math.sin(time * 1.6 + node.phase);
                    drawStar(node.x, node.y, node.size, fam.color, alpha * twinkle);
                });
            });

            var moteRgb = dark ? [255, 236, 200] : [176, 122, 32];
            motes.forEach(function (mote) {
                var ang = mote.ang + (reduced ? 0 : time * mote.speed * mote.dir);
                var r = baseR * mote.r;
                drawStar(cx + Math.cos(ang) * r, cy + Math.sin(ang) * r * 0.84, mote.size, moteRgb, 0.9);
            });

            particles.forEach(function (particle) {
                var path = pathOf(particle.fam);
                var at = advance(particle, path, dt);
                if (!at) return;
                var alpha = armAlpha(particle.fam.id);
                var rgb = particle.dir > 0
                    ? (dark ? [255, 244, 220] : [140, 88, 16])
                    : particle.fam.color;
                drawStar(at.x, at.y, particle.size, rgb, (dark ? 0.95 : 0.85) * alpha);
            });

            ctx.save();
            ctx.translate(cx, cy);
            ctx.strokeStyle = dark ? "rgba(220,230,255,0.16)" : "rgba(30,50,90,0.16)";
            ctx.lineWidth = 1;
            [0.2, 0.33].forEach(function (scale, index) {
                ctx.beginPath();
                ctx.ellipse(0, 0, baseR * scale, baseR * scale * 0.84, reduced ? 0 : time * (index ? -0.02 : 0.015), 0, Math.PI * 2);
                ctx.stroke();
            });
            ctx.restore();

            var glow = ctx.createRadialGradient(cx, cy, 0, cx, cy, baseR * 0.42);
            if (dark) {
                glow.addColorStop(0, "rgba(255,250,240,0.98)");
                glow.addColorStop(0.08, "rgba(255,214,150,0.72)");
                glow.addColorStop(0.2, "rgba(130,170,255,0.22)");
                glow.addColorStop(1, "rgba(130,170,255,0)");
            } else {
                glow.addColorStop(0, "rgba(255,252,246,1)");
                glow.addColorStop(0.1, "rgba(226,168,64,0.9)");
                glow.addColorStop(0.28, "rgba(30,64,140,0.18)");
                glow.addColorStop(1, "rgba(30,64,140,0)");
            }
            ctx.fillStyle = glow;
            ctx.beginPath();
            ctx.arc(cx, cy, baseR * 0.42, 0, Math.PI * 2);
            ctx.fill();
            ctx.fillStyle = dark ? "#fffef8" : "#fffaf0";
            ctx.beginPath();
            ctx.arc(cx, cy, Math.max(1.6, baseR * 0.012), 0, Math.PI * 2);
            ctx.fill();

            families.forEach(function (fam) { drawLabel(fam, activeId() === fam.id); });
            syncDom();
        }

        function syncDom() {
            var id = activeId();
            if (id === shown) return;
            shown = id;
            root.querySelectorAll("[data-galaxy-family]").forEach(function (el) {
                var on = el.dataset.galaxyFamily === id;
                el.classList.toggle("is-on", on);
                if (el.classList.contains("chip")) el.setAttribute("aria-pressed", on ? "true" : "false");
            });
            var live = root.querySelector("[data-galaxy-live]");
            if (!live) return;
            if (!id) {
                live.textContent = live.dataset.idle || "";
                return;
            }
            var chip = root.querySelector(".chip[data-galaxy-family='" + id + "']");
            live.textContent = chip && chip.dataset.summary ? chip.dataset.summary : "";
        }

        function loop(now) {
            if (stopped || !canvas.isConnected) {
                stop();
                return;
            }
            if (document.hidden) {
                raf = 0;
                return;
            }
            var dt = last ? Math.min(0.05, (now - last) / 1000) : 0;
            last = now;
            paint(now, reduced ? 0 : dt);
            if (!reduced) raf = requestAnimationFrame(loop);
        }

        function kick() {
            cancelAnimationFrame(raf);
            raf = 0;
            if (reduced || document.hidden) {
                last = 0;
                paint(performance.now(), 0);
                return;
            }
            last = 0;
            raf = requestAnimationFrame(loop);
        }

        function localPoint(event) {
            var rect = canvas.getBoundingClientRect();
            return { x: event.clientX - rect.left, y: event.clientY - rect.top };
        }

        function stop() {
            if (stopped) return;
            stopped = true;
            root.__galaxy = null;
            ac.abort();
            resizeObserver.disconnect();
            cancelAnimationFrame(raf);
        }

        canvas.addEventListener("pointermove", function (event) {
            if (event.pointerType === "touch") return;
            hoverId = hit(localPoint(event).x, localPoint(event).y);
            if (reduced) paint(performance.now(), 0);
        }, { signal: signal });

        canvas.addEventListener("pointerleave", function () {
            hoverId = null;
            if (reduced) paint(performance.now(), 0);
        }, { signal: signal });

        canvas.addEventListener("pointerdown", function (event) {
            var id = hit(localPoint(event).x, localPoint(event).y);
            if (!id) return;
            hoverId = id;
            if (reduced) paint(performance.now(), 0);
        }, { signal: signal });

        root.querySelectorAll(".chip").forEach(function (chip) {
            chip.addEventListener("pointerenter", function () {
                hoverId = chip.dataset.galaxyFamily;
                if (reduced) paint(performance.now(), 0);
            }, { signal: signal });
            chip.addEventListener("pointerleave", function () {
                if (hoverId === chip.dataset.galaxyFamily) hoverId = null;
                if (reduced) paint(performance.now(), 0);
            }, { signal: signal });
            chip.addEventListener("focus", function () {
                focusId = chip.dataset.galaxyFamily;
                if (reduced) paint(performance.now(), 0);
            }, { signal: signal });
            chip.addEventListener("blur", function () {
                if (focusId === chip.dataset.galaxyFamily) focusId = null;
                if (reduced) paint(performance.now(), 0);
            }, { signal: signal });
        });

        root.querySelectorAll(".card").forEach(function (card) {
            card.addEventListener("pointerenter", function () {
                hoverId = card.dataset.galaxyFamily;
                if (reduced) paint(performance.now(), 0);
            }, { signal: signal });
            card.addEventListener("pointerleave", function () {
                if (hoverId === card.dataset.galaxyFamily) hoverId = null;
                if (reduced) paint(performance.now(), 0);
            }, { signal: signal });
        });

        root.addEventListener("keydown", function (event) {
            if (event.key !== "Escape") return;
            focusId = null;
            hoverId = null;
            if (reduced) paint(performance.now(), 0);
        }, { signal: signal });

        var motion = window.matchMedia("(prefers-reduced-motion: reduce)");
        reduced = motion.matches;
        motion.addEventListener("change", function () {
            reduced = motion.matches;
            root.dataset.reducedMotion = reduced ? "true" : "false";
            if (reduced) time = 0;
            kick();
        }, { signal: signal });
        root.dataset.reducedMotion = reduced ? "true" : "false";

        document.addEventListener("visibilitychange", function () {
            if (!document.hidden) kick();
            else {
                cancelAnimationFrame(raf);
                raf = 0;
            }
        }, { signal: signal });

        var themeObserver = new MutationObserver(function () {
            sprites.clear();
            paint(performance.now(), 0);
        });
        themeObserver.observe(document.body, { attributes: true, attributeFilter: ["data-theme"] });
        themeObserver.observe(document.documentElement, { attributes: true, attributeFilter: ["style"] });
        signal.addEventListener("abort", function () { themeObserver.disconnect(); });

        resizeObserver.observe(stage);
        resize();
        kick();

        return { stop: stop };
    }

    boot();
    if (window.Blazor && window.Blazor.addEventListener) {
        window.Blazor.addEventListener("enhancedload", boot);
    }
})();
