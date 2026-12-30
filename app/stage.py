"""Optional, offline GTK presentation for the local Holly Field collector."""


def live_stage(gather):
    """Run the collector exactly once. Closing the display never cancels a report."""
    import queue
    import threading
    import time

    events = queue.SimpleQueue()
    done = threading.Event()
    output = {}
    start = time.monotonic()

    def receive(row):
        if isinstance(row, dict):
            events.put((time.monotonic() - start, dict(row)))

    def collect_once():
        try:
            output["result"] = gather(receive)
        except BaseException as exc:
            output["error"] = exc
        finally:
            done.set()

    worker = threading.Thread(target=collect_once, name="Holly-collector")
    worker.start()
    if threading.current_thread() is threading.main_thread():
        try:
            if not done.is_set():
                _holly_field_window(events, done, start)
        except Exception:
            # A headless session or missing desktop bindings must not stop collection.
            pass
    worker.join()
    if "error" in output:
        raise output["error"]
    return output["result"]


def _holly_field_window(events, done, start):
    import base64
    import math
    import queue
    import time
    import gi
    gi.require_version("Gtk", "3.0")
    from gi.repository import Gtk, Gdk, GLib, GdkPixbuf
    if not Gtk.init_check([])[0] or done.is_set():
        return
    try:
        import cairo
        gi.require_foreign("cairo")
    except Exception:
        cairo = None

    width, height = 1180, 634
    display = Gdk.Display.get_default()
    monitor = display.get_primary_monitor() or display.get_monitor(0)
    area = monitor.get_workarea()
    ratio = min(1.0, (area.width - 24) / width, (area.height - 56) / height)
    win = Gtk.Window(title="Holly Field   /   Local endpoint review")
    win.set_position(Gtk.WindowPosition.CENTER)
    win.set_default_size(int(width * ratio), int(height * ratio))
    win.set_resizable(False)
    win.set_name("holly-stage")
    style = Gtk.CssProvider()
    style.load_from_data(b"""
        #holly-stage, #holly-stage box { background-color:#06131d; color:#e3f4fd; }
        #holly-stage label { color:#d7e9f5; padding:4px; }
        #holly-stage button { background:#122c3a; color:#baf8f6; border:1px solid #38606b;
          border-radius:8px; font:600 14px Sans; padding:6px 15px; box-shadow:none; text-shadow:none; }
        #holly-stage button:hover { background:#17515a; color:white; }
        #holly-stage button:focus { border-color:#76ebde; }
        #holly-stage spinner { color:#66eace; }
    """)

    def styled(widget):
        widget.get_style_context().add_provider(style, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        return widget

    styled(win)
    image = None
    try:
        encoded = CONTENT.get("stage_image", "")
        if encoded:
            loader = GdkPixbuf.PixbufLoader.new_with_type("png")
            loader.write(base64.b64decode(encoded.split(",")[-1]))
            loader.close()
            image = loader.get_pixbuf()
            if image:
                # A single high-quality downsample keeps the frame loop inexpensive.
                k = min(1.0, 540 / min(image.get_width(), image.get_height()))
                if k < 1:
                    image = image.scale_simple(max(1, int(image.get_width() * k)),
                                               max(1, int(image.get_height() * k)),
                                               GdkPixbuf.InterpType.BILINEAR)
    except Exception:
        image = None

    mint, cyan, violet = "#6cffd2", "#6ce7ff", "#b9a2ff"
    white, muted, amber = "#f2fbff", "#9ab9cc", "#ffc085"
    colors = {"observed": mint, "review": amber, "unknown": violet}
    labels = {"observed": "Observed", "review": "Review", "unknown": "Unverified"}
    counts = dict.fromkeys(colors, 0)
    checks, samples = [], []
    pulse = [None, cyan]
    overlay = Gtk.Overlay()
    overlay.set_size_request(int(width * ratio), int(height * ratio))
    win.add(overlay)
    hide = styled(Gtk.Button.new_with_label("Hide   Esc"))
    hide.set_halign(Gtk.Align.END)
    hide.set_valign(Gtk.Align.START)
    hide.set_margin_end(int(28 * ratio))
    hide.set_margin_top(int(18 * ratio))
    hide.set_tooltip_text("Hide the live display and continue collecting in the background")
    hide.connect("clicked", lambda *_: win.close())
    closed = [False]

    def finish(*_):
        closed[0] = True
        if Gtk.main_level():
            Gtk.main_quit()

    def keypress(_, event):
        if event.keyval == Gdk.KEY_Escape:
            win.close()
            return True
        return False

    win.connect("destroy", finish)
    win.connect("key-press-event", keypress)
    move = Gtk.Settings.get_default().get_property("gtk-enable-animations")
    timer_id = [0]
    fallback = []
    rgb = {}
    pi = math.pi
    tau = 2 * pi

    def plain_stage():
        # GTK images, text and spinner still work without the optional pycairo bridge.
        frame = styled(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=15))
        frame.set_border_width(26)
        title = styled(Gtk.Label(xalign=0))
        title.set_markup('<span foreground="#79ffe0" size="21000" weight="bold">HOLLY  /  FIELD</span>'
                         '     <span foreground="#98bacc">LOCAL ENDPOINT REVIEW</span>')
        frame.pack_start(title, False, False, 0)
        body = styled(Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=28))
        frame.pack_start(body, True, True, 0)
        if image:
            k = min(370 * ratio / image.get_width(), 420 * ratio / image.get_height())
            portrait = image.scale_simple(max(1, int(k * image.get_width())), max(1, int(k * image.get_height())),
                                          GdkPixbuf.InterpType.BILINEAR)
            body.pack_start(Gtk.Image.new_from_pixbuf(portrait), False, False, 0)
        right = styled(Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14))
        body.pack_start(right, True, True, 0)
        for i in range(3):
            label = styled(Gtk.Label(xalign=0, yalign=0))
            label.set_line_wrap(True)
            label.set_max_width_chars(65)
            fallback.append(label)
            right.pack_start(label, i == 1, True, 0)
        line = styled(Gtk.Box(spacing=10))
        spinner = styled(Gtk.Spinner())
        spinner.start()
        line.pack_start(spinner, False, False, 0)
        line.pack_start(styled(Gtk.Label(label="Reading local evidence. You can hide this window while the report finishes.")), False, False, 0)
        frame.pack_start(line, False, False, 0)
        overlay.add(frame)

    def plain_update(elapsed):
        safe = GLib.markup_escape_text
        fallback[0].set_markup("     ".join(
            '<span foreground="{}" size="14000" weight="bold">{}  {}</span>'.format(
                colors[s], counts[s], labels[s]) for s in counts))
        fallback[1].set_markup("\n\n".join(
            '<span foreground="{}" weight="bold">{}    {}</span>\n{}'.format(
                colors[state], safe(source), labels[state], safe(note[:92]))
            for _, source, note, state in checks[-4:][::-1]))
        fallback[2].set_text("Elapsed {:.1f} s    /    ".format(elapsed) +
                             (samples[-1][2] if samples else "Gathering observations"))

    def scene(widget, c):
        elapsed = time.monotonic() - start
        t = elapsed if move else 0
        w, h = widget.get_allocated_width(), widget.get_allocated_height()
        s = min(w / width, h / height)
        c.translate((w - width * s) / 2, (h - height * s) / 2)
        c.scale(s, s)

        def rgba(col, opacity=1):
            if col not in rgb:
                rgb[col] = tuple(int(col[i:i + 2], 16) / 255 for i in (1, 3, 5))
            return (*rgb[col], opacity)

        def ink(col, opacity=1):
            c.set_source_rgba(*rgba(col, opacity))

        def rect(x, y, a, b, col, opacity=1):
            c.rectangle(x, y, a, b)
            ink(col, opacity)
            c.fill()

        def panel(x, y, a, b, color, border="#244250", r=14):
            c.new_sub_path()
            for j, (u, v) in enumerate(((x+a-r, y+r), (x+a-r, y+b-r), (x+r, y+b-r), (x+r, y+r))):
                c.arc(u, v, r, (j-1)*pi/2, j*pi/2)
            c.close_path()
            ink(color)
            c.fill_preserve()
            ink(border)
            c.set_line_width(1)
            c.stroke()

        def halo(x, y, size, col, alpha):
            grad = cairo.RadialGradient(x, y, 0, x, y, size)
            grad.add_color_stop_rgba(0, *rgba(col, alpha))
            grad.add_color_stop_rgba(1, *rgba(col, 0))
            c.set_source(grad)
            c.rectangle(x-size, y-size, 2*size, 2*size)
            c.fill()

        def ray(x, y, u, v, col, a=1, stroke=1):
            ink(col, a)
            c.set_line_width(stroke)
            c.move_to(x, y)
            c.line_to(u, v)
            c.stroke()

        def arc(x, y, radius, col, alpha=1, stroke=1, angle=0, span=tau):
            ink(col, alpha)
            c.set_line_width(stroke)
            c.new_path()
            c.arc(x, y, radius, angle, angle+span)
            c.stroke()

        def text(x, y, value, size=14, color=white, bold=False, mono=False, limit=None, right=False):
            c.select_font_face("DejaVu Sans Mono" if mono else "DejaVu Sans",
                               cairo.FONT_SLANT_NORMAL,
                               cairo.FONT_WEIGHT_BOLD if bold else cairo.FONT_WEIGHT_NORMAL)
            c.set_font_size(size)
            value = str(value)
            if limit and c.text_extents(value)[4] > limit:
                lo, hi = 0, len(value)
                while lo < hi:
                    mid = (lo + hi + 1) // 2
                    if c.text_extents(value[:mid] + "…")[4] <= limit:
                        lo = mid
                    else:
                        hi = mid - 1
                value = value[:lo] + "…"
            c.move_to(x - (c.text_extents(value)[4] if right else 0), y)
            ink(color)
            c.show_text(value)

        rect(-10, -10, width+20, height+20, "#06121c")
        halo(195, 208, 395, "#086972", .33)
        halo(1038, 85, 385, "#453787", .21)
        rect(0, 0, width, 2, mint, .55)
        # Instrument header and geometric H monogram.
        panel(28, 17, 40, 40, "#0b363e", "#327e83", 10)
        for x in (40, 55):
            ray(x, 27, x-4, 47, mint, 1, 3.3)
        ray(38, 37, 54, 37, cyan, 1, 3.3)
        text(82, 45, "HOLLY", 24, white, True)
        text(186, 44, "/", 20, "#4f7789")
        text(207, 43, "FIELD", 18, cyan, True, True)
        text(301, 43, "LOCAL ENDPOINT REVIEW", 13, muted, False, True)
        arc(797, 37, 3, mint, 1, 3)
        arc(797, 37, 7 + 3*math.sin(t*3), mint, .35)
        text(814, 42, "COLLECTING", 13, mint, True, True)
        text(1004, 43, "{:.1f} s".format(elapsed), 17, white, True, True, right=True)

        # Artwork, holographic orbit and a pulse tied to actual collector callbacks.
        panel(28, 76, 375, 528, "#0a1e2c", "#2d5662")
        c.save()
        c.rectangle(29, 87, 373, 460)
        c.clip()
        halo(215, 261, 244, "#305598", .68)
        if image:
            iw, ih = image.get_width(), image.get_height()
            scale = max(373 / iw, 429 / ih)
            c.save()
            c.translate(215-iw*scale*.5, 85-(ih*scale-429)*.32)
            c.scale(scale, scale)
            Gdk.cairo_set_source_pixbuf(c, image, 0, 0)
            c.paint()
            c.restore()
        else:
            # Fallback instrument display, independent of any measured intensities.
            for j in range(11):
                phase = t*.34 + j*pi/11
                c.save()
                c.translate(215, 271)
                c.rotate(-.26)
                c.scale(max(.018, abs(math.cos(phase))), 1)
                arc(0, 0, 122, cyan, .6, 1.3)
                c.restore()
            for j in range(-6, 7):
                c.save()
                c.translate(215+math.sin(j*.21)*31, 271+math.sin(j*.21)*118)
                c.rotate(-.26)
                c.scale(1, .21)
                arc(0, 0, 122*math.cos(j*.21), mint, .65, 2)
                c.restore()
            halo(165, 229, 116, "#2dfaf5", .27)
        grad = cairo.LinearGradient(0, 86, 0, 514)
        for offset, alpha in ((0, .84), (.14, .05), (.6, 0), (.84, .58), (1, 1)):
            grad.add_color_stop_rgba(offset, *rgba("#0a1e2c", alpha))
        c.set_source(grad)
        c.paint()
        for j in range(94):
            rect(30, 100+4*j, 372, 1, cyan, .036)
        for side in (-1, 1):
            x = 215 + side*165
            for j in range(23):
                y = 190+8*j
                ray(x, y, x-side*(10 if j%5==1 else 4), y, cyan, .68)
            for i in range(3):
                a = side*t*.4 + i*tau/3
                arc(215, 276, 154+side*4, cyan if side < 0 else violet, .72, 1.6, a, .5)
                arc(215, 276, 153+side*5, white, .5, .7, a+.6, .42)
        scan = 130+(t*73)%294
        glow = cairo.LinearGradient(0, scan-43, 0, scan)
        glow.add_color_stop_rgba(0, *rgba(mint, 0))
        glow.add_color_stop_rgba(1, *rgba(cyan, .16))
        c.set_source(glow)
        c.rectangle(32, scan-43, 368, 43)
        c.fill()
        ray(45, scan, 387, scan, cyan, .62)
        halo(50, scan, 15, mint, .85)
        halo(383, scan, 15, cyan, .7)
        if move and pulse[0] is not None:
            age = (elapsed-pulse[0])/.75
            if 0 <= age < 1:
                arc(215, 276, 135+age*47, pulse[1], .74*(1-age), 1.6)
        c.restore()
        text(49, 112, "H O L L Y   /   01", 12, mint, True, True)
        text(380, 112, "OFFLINE", 12, white, True, True, right=True)
        text(51, 463, "Link sampling" if samples else "Endpoint review", 24, white, True)
        text(52, 490, "Local evidence  /  Read only", 15, muted)
        ray(50, 512, 380, 512, "#284653")
        text(51, 544, "LINK COUNTERS", 12, cyan, True, True)
        text(380, 544, str(len(samples))+(" sample" if len(samples)==1 else " samples"), 12, muted, False, True, right=True)
        if samples:
            last = samples[-1][2]
            if len(last) > 39:
                pivot = last.rfind(" ", 0, 39)
                pivot = pivot if pivot > 10 else 39
                text(51, 567, last[:pivot], 14, white, False, False, 330)
                text(51, 587, last[pivot:].strip(), 14, white, False, False, 330)
            else:
                text(51, 577, last, 16, white, True, False, 330)
        else:
            text(51, 575, "Waiting for a reading", 15, muted)

        # Counts exclude recurring counter samples. Each arc is a share of received checks.
        total = sum(counts.values())
        for i, key in enumerate(counts):
            x = 421+249*i
            panel(x, 76, 233, 102, "#0d202d")
            col = colors[key]
            text(x+18, 107, labels[key].upper(), 13, col, True, True)
            text(x+17, 155, counts[key], 37, white, True)
            arc(x+184, 127, 26, "#203e4d", 1, 5)
            if counts[key]:
                arc(x+184, 127, 26, col, 1, 5, -pi/2, tau*counts[key]/total)
            for j in range(12):
                a = tau*j/12
                ray(x+184+math.cos(a)*32, 127+math.sin(a)*32,
                    x+184+math.cos(a)*35, 127+math.sin(a)*35, col, .5)
        panel(421, 196, 731, 408, "#0b1c28")
        text(444, 231, "Evidence stream", 19, white, True)
        text(1129, 230, str(total)+" CHECKS RECEIVED", 12, cyan, True, True, right=True)
        ray(444, 249, 1128, 249, "#284656")
        # Rotate real, timestamped evidence pages while counters are still arriving.
        pages = max(1, (len(checks) + 3) // 4)
        first = (int(elapsed / 2.4) % pages) * 4 if move else 0
        feed = checks[::-1][first:first+4]
        if not feed:
            text(444, 299, "Waiting for local evidence…", 17, muted)
        for i, (at, source, note, state) in enumerate(feed):
            y = 250 + i*78
            col = colors[state]
            if not i:
                rect(423, y, 727, 77, col, .045)
                rect(422, y, 3, 77, col, .94)
            text(444, y+21, "{:05.1f}s".format(at), 12, muted, False, True)
            text(522, y+21, source, 14, white, True, False, 452)
            text(1128, y+21, labels[state].upper(), 12, col, True, True, right=True)
            c.select_font_face("DejaVu Sans")
            c.set_font_size(14)
            if c.text_extents(note)[4] > 674:
                first = ""
                for word in note.split():
                    if c.text_extents((first+" "+word).strip())[4] > 674:
                        break
                    first = (first+" "+word).strip()
                text(444, y+43, first, 14, "#bed6e4", limit=674)
                text(444, y+62, note[len(first):].strip(), 14, "#bed6e4", limit=674)
            else:
                text(444, y+49, note, 14, "#bed6e4", limit=674)
            ray(444, y+77, 1128, y+77, "#203849")
        text(444, 588, "Evidence page %d of %d   /   The report opens when sampling ends." % (first // 4 + 1, pages), 13, muted)
        return True

    canvas = None
    if cairo is not None:
        canvas = Gtk.DrawingArea()
        def paint(widget, c):
            try:
                return scene(widget, c)
            except Exception:
                GLib.idle_add(win.destroy)
                return True
        canvas.connect("draw", paint)
        overlay.add(canvas)
    else:
        plain_stage()
    overlay.add_overlay(hide)

    def refresh():
        try:
            if closed[0] or done.is_set():
                timer_id[0] = 0
                if not closed[0]:
                    win.destroy()
                return False
            while True:
                try:
                    at, row = events.get_nowait()
                except queue.Empty:
                    break
                state = row.get("state", "unknown")
                if state not in counts:
                    state = "unknown"
                source = " ".join(str(row.get("source", "")).split())[:72]
                note = " ".join(str(row.get("note", "")).split())[:360]
                event = (at, source, note, state)
                if row.get("id") == "sample":
                    samples.append(event)
                else:
                    checks.append(event)
                    counts[state] += 1
                pulse[:] = [at, colors[state]]
            if canvas is not None:
                canvas.queue_draw()
            else:
                plain_update(time.monotonic() - start)
            return True
        except Exception:
            timer_id[0] = 0
            win.destroy()
            return False

    try:
        if not done.is_set():
            win.show_all()
            timer_id[0] = GLib.timeout_add(42 if canvas is not None and move else 130, refresh)
            if not closed[0]:
                Gtk.main()
    finally:
        if timer_id[0]:
            GLib.source_remove(timer_id[0])
        if not closed[0]:
            win.destroy()
