package ui

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/platform"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/origin"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/svcctl"
)

// StatusData is everything the dashboard shows.
type StatusData struct {
	Cfg     *config.Config
	State   *config.State
	Service svcctl.State
	Alerts  []*alerts.Alert
	Err     error
	At      time.Time
	// Limited: not running as administrator. ABA's own files (which list every
	// bait and alert) can't be read then, so the dashboard shows the summary the
	// service publishes for everyone: health and counts, no details.
	Limited               bool
	AlertCount, OpenCount int
}

func LoadStatus() StatusData {
	d := StatusData{At: time.Now()}
	d.Service, _ = svcctl.Status()
	d.Cfg, d.Err = config.LoadConfig()
	if d.Err == nil {
		d.State, _ = config.LoadState()
		d.Alerts, _ = alerts.List(8)
		return d
	}
	if errors.Is(d.Err, config.ErrNotInstalled) {
		return d
	}
	// No access: fall back to the public summary.
	pub, err := config.LoadPublic()
	if err != nil {
		if d.Service == svcctl.Running {
			d.Err = errors.New("ABA is running, but its status isn't available yet (it's published within a minute of starting)")
		}
		return d
	}
	d.Err, d.Limited = nil, true
	d.Cfg, d.State = pub.View()
	d.AlertCount, d.OpenCount = pub.Alerts, pub.OpenAlerts
	return d
}

// actionList says in plain words what happens to a reader of some tier.
func actionList(acts []config.Action, indonesian bool) string {
	if len(acts) == 0 {
		return Dim.Render(Text(indonesian, "alert only", "hanya peringatan"))
	}
	words := map[config.Action]string{
		config.ActionFreeze: Text(indonesian, "frozen", "dibekukan"),
		config.ActionBlockProgram: Text(indonesian, "internet cut", "internet diputus"),
		config.ActionKill: Text(indonesian, "killed", "dihentikan"),
		config.ActionIsolate: Text(indonesian, platform.Capital(platform.PC)+" isolated", "komputer terisolasi"),
		config.ActionDisableAdapters: Text(indonesian, "adapters off", "adaptor jaringan mati"),
	}
	var s []string
	for _, a := range acts {
		s = append(s, words[a])
	}
	return strings.Join(s, " + ")
}

// plural: "1 program", "3 programs".
func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func countIn(n int, one, many string, indonesian bool) string {
	if indonesian {
		return fmt.Sprintf("%d %s", n, one)
	}
	return plural(n, one, many)
}

// RenderStatus draws the dashboard.
func RenderStatus(d StatusData) string {
	indonesian := LanguageID()
	text := func(english, translated string) string { return Text(indonesian, english, translated) }
	var b strings.Builder
	b.WriteString(Banner(Tagline) + "\n\n")
	if d.Err != nil {
		b.WriteString(Bad.Render(IconBad+" ") + d.Err.Error() + "\n\n" + Hint(text("Set it up with", "Siapkan dengan"), "aba install") + "\n")
		return b.String()
	}
	cfg, st := d.Cfg, d.State
	w := Width()

	// Emergency banner.
	incident := st != nil && (st.Isolation != nil || len(st.Frozen) > 0 || len(st.Blocked) > 0)
	if incident {
		var lines []string
		if st.Isolation != nil {
			line := text("This "+platform.PC+" is cut off from the network since ", "Komputer ini terputus dari jaringan sejak ") + st.Isolation.Since.Format("Jan 2 15:04")
			if !d.Limited && st.Isolation.AlertID != "" {
				line += text(" (alert ", " (peringatan ") + shortID(st.Isolation.AlertID) + ")"
			}
			lines = append(lines, line+".")
		}
		if len(st.Frozen) > 0 {
			lines = append(lines, countIn(len(st.Frozen), "proses", "proses", indonesian)+text(" frozen.", " dibekukan."))
		}
		if len(st.Blocked) > 0 {
			lines = append(lines, countIn(len(st.Blocked), "program", "programs", indonesian)+text(" cut off from the internet.", " diputus dari internet."))
		}
		look := Hint(text("Look at it:", "Lihat peringatan:"), "aba alerts show <id>")
		if d.Limited {
			look = Hint(text("Look at it:", "Lihat peringatan:"), "aba alerts")
		}
		lines = append(lines, "", look+"     "+Hint(text("Undo everything when safe:", "Batalkan semuanya jika aman:"), "aba release"))
		box := lipgloss.NewStyle().Border(lipgloss.ThickBorder()).BorderForeground(Jaw).Padding(0, 2).Width(w - 2).
			Render(Bad.Bold(true).Render(text("● RESPONSE ACTIVE", "● RESPONS AKTIF")) + "\n" + strings.Join(lines, "\n"))
		b.WriteString(box + "\n\n")
	}

	// Protection card.
	now := d.At
	if now.IsZero() {
		now = time.Now()
	}
	// Match the five-minute heartbeat window in the locked view.
	fresh := st != nil && !st.Heartbeat.IsZero() && now.Sub(st.Heartbeat) <= 5*time.Minute
	svcOK := d.Service == svcctl.Running
	svcLine := Check(svcOK, text("Service ", "Layanan ")+string(d.Service))
	if svcOK && !fresh {
		svcLine = Warn.Render(IconWarn) + " " + text("Service running, no recent check-in", "Layanan berjalan, belum ada laporan terbaru")
	} else if svcOK {
		// People find it among their services and processes and wonder what it is.
		svcLine += Dim.Render("  " + paths.ServiceDisplayName + ", " + filepath.Base(paths.InstalledService()))
	}
	prot := []string{svcLine}
	healthy, total := 0, 0
	failedCheck := false
	if st != nil {
		for _, h := range st.Health {
			if h.OK && (h.Name == "Baits" || h.Name == "Network guard") {
				continue
			}
			failedCheck = failedCheck || h.Bad()
			label := h.Name
			if h.Detail != "" {
				label += ": " + h.Detail
			}
			if h.Known {
				// you said you know (`aba know`): a fact, not a problem
				prot = append(prot, Dim.Render("· "+label+" (you know)"))
				continue
			}
			prot = append(prot, Check(h.OK, label))
		}
		for _, bs := range st.Baits {
			if bs.Status == "retired" {
				continue
			}
			total++
			if bs.Status == "ok" {
				healthy++
			}
		}
	}
	baitsOK := total > 0 && healthy == total
	prot = append(prot, Check(baitsOK, text(fmt.Sprintf("%d of %d baits healthy", healthy, total), fmt.Sprintf("%d dari %d umpan berfungsi", healthy, total))))
	// Stalls (the service not getting to run): said when there were any
	// this week, or when a tester switched the stall watch on.
	if st != nil {
		if line, show := StallLine(cfg, st, now); show {
			prot = append(prot, line)
		}
	}
	if st != nil && !st.Heartbeat.IsZero() {
		prot = append(prot, Fainter.Render(text("last check ", "pemeriksaan terakhir ")+Ago(st.Heartbeat)))
	}

	// Response card.
	var resp []string
	if d.Limited {
		// How ABA is set to respond isn't published either: a stealer that can
		// read "alerts only" knows nothing will stop it.
		resp = append(resp, Dim.Render(text("settings    ", "pengaturan  ")) + text("shown to administrators", "ditampilkan untuk administrator"))
	} else {
		resp = append(resp, Bold.Render(cfg.PresetName()))
		resp = append(resp, Dim.Render(text("critical    ", "kritis       "))+actionList(cfg.Responses[config.TierCritical], indonesian))
		resp = append(resp, Dim.Render(text("suspicious  ", "mencurigakan "))+actionList(cfg.Responses[config.TierWarn], indonesian))
	}
	if st != nil && st.Isolation != nil {
		resp = append(resp, Dim.Render(text("network     ", "jaringan     "))+Bad.Bold(true).Render(text("isolated", "terisolasi")))
	} else {
		resp = append(resp, Dim.Render(text("network     ", "jaringan     "))+Good.Render(text("online", "tersambung")))
	}
	ver := "version ?"
	if st != nil && st.ServiceVersion != "" {
		ver = st.ServiceVersion
	}
	switch {
	case cfg.AutoUpdate && st != nil && st.Update != nil && !st.Update.UpdatedAt.IsZero() && time.Since(st.Update.UpdatedAt) < 7*24*time.Hour:
		ver += " · updated " + Ago(st.Update.UpdatedAt)
	case cfg.AutoUpdate:
		ver += " · auto-update on"
	default:
		ver += " · auto-update off"
	}
	resp = append(resp, Fainter.Render(ver))

	// The one line that matters: is this PC protected right now?
	status := Good.Bold(true).Render(text("● Protected", "● Terlindungi")) + Dim.Render(text(fmt.Sprintf("  ·  %d baits armed", healthy), fmt.Sprintf("  ·  %d umpan aktif", healthy)))
	switch {
	case !svcOK:
		status = Bad.Bold(true).Render(text("● Not protected", "● Tidak terlindungi")) + Dim.Render(text("  ·  the service isn't running: ", "  ·  layanan tidak berjalan: ")) + Code.Render("aba doctor --fix")
	case !fresh:
		status = Bad.Bold(true).Render(text("● Not protected", "● Tidak terlindungi")) + Dim.Render(text("  ·  no recent service check-in. Run ", "  ·  layanan belum melapor. Jalankan ")) + Code.Render("aba doctor")
	case incident:
		status = "" // The emergency banner above takes precedence over routine checks.
	case !baitsOK:
		status = Warn.Bold(true).Render(text("● Needs attention", "● Perlu perhatian")) + Dim.Render(text("  ·  some baits are missing or changed: ", "  ·  beberapa umpan hilang atau berubah: ")) + Code.Render("aba doctor --fix")
	case failedCheck:
		status = Warn.Bold(true).Render(text("● Needs attention", "● Perlu perhatian")) + Dim.Render(text("  ·  a health check failed. Run ", "  ·  pemeriksaan kesehatan gagal. Jalankan ")) + Code.Render("aba doctor")
	}
	if status != "" {
		b.WriteString(" " + status + "\n\n")
	}

	half := (w - 3) / 2
	// One row per line in the cards: cut what doesn't fit (card border and
	// padding take 6 columns).
	fit := func(lines []string, width int) string {
		for i, l := range lines {
			if lipgloss.Width(l) > width-6 {
				lines[i] = Truncate(l, width-6)
			}
		}
		return strings.Join(lines, "\n")
	}
	left := Card.Width(half).Render(Section.Render(text("Protection", "Perlindungan")) + "\n" + fit(prot, half))
	right := Card.Width(w - 3 - half).Render(Section.Render(text("Response", "Respons")) + "\n" + fit(resp, w-3-half))
	if !Cuts() {
		// Saved to a file or piped: one card above the other, each as wide
		// as its longest line, so no line is cut or broken in two.
		left = Card.Render(Section.Render(text("Protection", "Perlindungan")) + "\n" + strings.Join(prot, "\n"))
		right = Card.Render(Section.Render(text("Response", "Respons")) + "\n" + strings.Join(resp, "\n"))
		b.WriteString(left + "\n" + right + "\n")
	} else if w < 70 {
		b.WriteString(left + "\n" + right + "\n")
	} else {
		b.WriteString(lipgloss.JoinHorizontal(lipgloss.Top, left, " ", right) + "\n")
	}
	if !d.Limited && cfg.StrictCheckOwed {
		// It was in learning mode when the update that removed it came:
		// suspicious programs are frozen now, not only reported. Said under
		// the cards, full width, one sentence a line, so the command is never
		// cut (an 80-column console leaves a card 33 columns).
		b.WriteString(" " + Warn.Render(text("Learning mode is gone:", "Mode pembelajaran telah berakhir:")) + Dim.Render(text(" suspicious apps are frozen now.", " aplikasi mencurigakan kini dibekukan.")) + "\n" +
			" " + Hint(text("See which of yours:", "Lihat aplikasi Anda:"), "aba preset --review") + "\n")
	}

	// Alerts.
	b.WriteString(Heading(" "+text("Recent alerts", "Peringatan terbaru")) + "\n")
	if d.Limited {
		// What touched which bait is for administrators' eyes only.
		switch {
		case d.AlertCount == 0:
			b.WriteString(Dim.Render("  "+text("Nothing has touched your baits yet. ", "Belum ada yang menyentuh umpan Anda. ")) + Hint(text("See what a catch looks like:", "Lihat contoh deteksi:"), "aba test") + "\n")
		case d.OpenCount > 0:
			b.WriteString("  " + Warn.Render(text(plural(d.OpenCount, "alert is", "alerts are")+" waiting for your answer", countIn(d.OpenCount, "peringatan menunggu jawaban", "peringatan menunggu jawaban", indonesian)) +
				Dim.Render(text(fmt.Sprintf(" (%d in total).  ", d.AlertCount), fmt.Sprintf(" (total %d).  ", d.AlertCount))) + Hint(text("See them:", "Lihat:"), "aba alerts") + "\n")
		default:
			b.WriteString(Dim.Render("  "+text(plural(d.AlertCount, "alert", "alerts")+" in the history, all answered.  ", countIn(d.AlertCount, "peringatan di riwayat, semuanya sudah ditangani.  ", "peringatan di riwayat, semuanya sudah ditangani.  ", indonesian))) + Hint(text("See them:", "Lihat:"), "aba alerts") + "\n")
		}
		b.WriteString(Fainter.Render("  "+text("Alerts and baits are only shown to administrators (the commands ask for it).", "Peringatan dan umpan hanya ditampilkan kepada administrator (perintah akan meminta izin).")) + "\n")
	} else if len(d.Alerts) == 0 {
		b.WriteString(Dim.Render("  "+text("Nothing has touched your baits yet. ", "Belum ada yang menyentuh umpan Anda. ")) + Hint(text("See what a catch looks like:", "Lihat contoh deteksi:"), "aba test") + "\n")
	} else {
		b.WriteString(AlertTable(d.Alerts, w) + "\n")
	}
	return b.String()
}

// actionTag is what an alert list says about something ABA did ("" for
// nothing worth a word).
func actionTag(a config.Action, indonesian bool) string {
	return map[config.Action]string{
		config.ActionFreeze:          Text(indonesian, "frozen", "dibekukan"),
		config.ActionBlockProgram:    Text(indonesian, "internet cut", "internet diputus"),
		config.ActionKill:            Text(indonesian, "killed", "dihentikan"),
		config.ActionIsolate:         Text(indonesian, platform.Capital(platform.PC)+" isolated", "komputer terisolasi"),
		config.ActionDisableAdapters: Text(indonesian, "adapters off", "adaptor jaringan mati"),
		config.ActionLeftRunning:     Text(indonesian, "left running", "dibiarkan berjalan"),
		config.ActionPutBack:         Text(indonesian, "put back", "dipulihkan"),
	}[a]
}

// AlertTable renders a compact list of alerts.
func AlertTable(list []*alerts.Alert, w int) string {
	indonesian := LanguageID()
	var b strings.Builder
	whoW := 8 // "PROGRAM", or the longest name up to 22
	for _, a := range list {
		whoW = max(whoW, min(lipgloss.Width(alerts.Visible(a.ShownName())), 22)) // (a script by its name, as the app says it)
	}
	whatW := w - 2 - 12 - 2 - 12 - 2 - whoW - 2 - 6
	head := fmt.Sprintf("  %-12s  %-12s  %-*s  %-*s  %s",
		Text(indonesian, "WHEN", "WAKTU"), Text(indonesian, "SEVERITY", "TINGKAT"),
		whoW, Text(indonesian, "PROGRAM", "PROGRAM"), whatW, Text(indonesian, "WHAT IT READ", "YANG DIBACA"), "ID")
	b.WriteString(Fainter.Render(head) + "\n")
	for _, a := range list {
		when := a.Time.Local().Format("Jan 02 15:04")
		what := ""
		if len(a.Baits) > 0 {
			what = a.Baits[0].Name
			if len(a.Baits) > 1 {
				what += fmt.Sprintf(" +%d more", len(a.Baits)-1)
			}
		} else {
			what = a.Title
		}
		var tags []string
		if a.Test {
			tags = append(tags, "test")
		}
		if len(a.Verdict.Swept) > 1 {
			tags = append(tags, "sweep")
		}
		for _, r := range a.Actions {
			if !r.OK {
				continue
			}
			// (once each: a catch that also cut another program's internet
			// said "internet cut · internet cut", Mac VM, desktop round 6)
			if tag := actionTag(r.Action, indonesian); tag != "" && !slices.Contains(tags, tag) {
				tags = append(tags, tag)
			}
		}
		status := ""
		switch a.Status {
		case "resolved":
			status = Good.Render("✓ " + a.Note)
			if a.Note == "" {
				status = Good.Render("✓ " + Text(indonesian, "resolved", "selesai"))
			}
		case alerts.StatusNoted:
			// A privacy or startup alert is a heads-up, not a program judged
			// harmless: nothing to add.
			status = notedWhy(a)
			if status != "" {
				status = Fainter.Render(status)
			}
		}
		tier := lipgloss.NewStyle().Width(12).Render(TierDot(a.Tier) + " " + TierWord(a.Tier))
		who := Cell(Plain.Render(alerts.Visible(a.ShownName())), whoW)
		whatCol := Cell(what, whatW)
		b.WriteString(fmt.Sprintf("  %s  %s  %s  %s  %s\n", Dim.Render(when), tier, who, whatCol, Fainter.Render(shortID(a.ID))))
		// A second line only when there's something to say about it.
		if len(tags) > 0 || status != "" {
			sub := strings.Repeat(" ", 2+12+2+12+2)
			if len(tags) > 0 {
				sub += Dim.Render(strings.Join(tags, " · "))
				if status != "" {
					sub += Dim.Render("  ·  ")
				}
			}
			b.WriteString(sub + status + "\n")
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// AlertDetail renders one alert fully.
func AlertDetail(a *alerts.Alert) string {
	var b strings.Builder
	w := Width() - 2
	wrap := func(s string, indent int) string {
		return lipgloss.NewStyle().PaddingLeft(indent).Width(w).Render(s)
	}
	b.WriteString("\n" + TierBadge(a.Tier) + " " + Bold.Render(a.Title) + "\n")
	b.WriteString(Dim.Render(a.Time.Local().Format("Mon Jan 2 2006, 15:04:05")+"  ·  alert "+shortID(a.ID)) + "\n")
	if a.Summary != "" {
		b.WriteString("\n" + wrap(Plain.Render(a.Summary), 0) + "\n")
	}
	if a.Test {
		b.WriteString(Info.Render("This was a test run by `aba test`.") + "\n")
	}
	if len(a.Baits) > 0 {
		b.WriteString(Heading("Baits touched") + "\n")
		for _, h := range a.Baits {
			b.WriteString(fmt.Sprintf("  %s %s %s\n    %s\n", Dim.Render(h.Time.Local().Format("15:04:05.000")), h.Access, Bold.Render(h.Name), Fainter.Render(h.Path)))
		}
	}
	if ap := a.Findings; ap != nil {
		b.WriteString(Heading("Did it take your real data?") + "\n")
		style := Warn
		switch ap.Answer {
		case alerts.AnswerRead:
			style = Bad
		case alerts.AnswerNoSign:
			style = Good
		}
		b.WriteString(wrap(style.Render(ap.Headline), 2) + "\n")
		for i, st := range ap.Steps {
			if i == 3 {
				b.WriteString(Fainter.Render(fmt.Sprintf("    + %d more", len(ap.Steps)-3)) + "\n")
				break
			}
			b.WriteString(wrap(fmt.Sprintf("%d. %s", i+1, st), 4) + "\n")
		}
	}
	if p := a.Process; p != nil {
		b.WriteString(Heading("Reader") + "\n")
		rows := [][2]string{{"Process", processLine(alerts.Visible(a.ExeName()), p)}}
		if p.Image != "" {
			rows = append(rows, [2]string{"Path", alerts.Visible(p.Image)})
		}
		sig := p.Signature.String()
		if p.Signature.Valid {
			sig = Good.Render(sig)
		} else {
			sig = Bad.Render(sig)
		}
		rows = append(rows, [2]string{"Signature", sig})
		if p.CommandLine != "" {
			rows = append(rows, [2]string{"Command", Truncate(alerts.Visible(p.CommandLine), Width()-14)})
		}
		if p.User != "" {
			rows = append(rows, [2]string{"User", p.User})
		}
		if p.SHA256 != "" {
			rows = append(rows, [2]string{"SHA-256", p.SHA256})
		}
		if l := p.HowLine(); l != "" {
			rows = append(rows, [2]string{"Got here", Truncate(l, Width()-14)})
		}
		if o := p.Origin; o != nil {
			where := origin.Full(o.URL) // (long tokens in it cut)
			if where == "" {
				where = o.Where()
			}
			rows = append(rows, [2]string{"Downloaded", Truncate(alerts.Visible(where), Width()-14)})
			if o.URL != "" && o.Referrer != "" {
				ref := origin.Full(o.Referrer)
				if ref == "" {
					ref = o.Referrer
				}
				rows = append(rows, [2]string{"  from page", Truncate(alerts.Visible(ref), Width()-14)})
			}
			if o.Via != "" && o.URL != "" {
				rows = append(rows, [2]string{"  by", o.Via})
			}
			if !strings.EqualFold(o.File, p.Image) {
				rows = append(rows, [2]string{"  marked on", Truncate(o.File, Width()-14)})
			}
		}
		if h := p.Hosted; h != nil {
			rows = append(rows, [2]string{"Ran", Truncate(h.Line(nil), Width()-14)})
			if h.SHA256 != "" {
				rows = append(rows, [2]string{"  SHA-256", h.SHA256})
			}
			if o := h.Origin; o != nil {
				rows = append(rows, [2]string{"  downloaded", Truncate(alerts.Visible(o.Where()), Width()-14)})
			}
		}
		for i, par := range p.Parents {
			label := "Parent"
			if i > 0 {
				label = strings.Repeat(" ", 2*i) + "└ parent"
			}
			v := fmt.Sprintf("pid %d (exited)", par.PID)
			if !par.Exited {
				v = fmt.Sprintf("%s (pid %d)", alerts.Visible(par.Image), par.PID)
				if par.Signer != "" {
					v += ", signed by " + alerts.Visible(par.Signer)
				}
			}
			rows = append(rows, [2]string{label, v})
		}
		b.WriteString(indent(KV(rows), 2) + "\n")
		for _, l := range alerts.SecurityLines(p) {
			b.WriteString(wrap(Warn.Render(l), 2) + "\n")
		}
		if len(p.Modules) > 0 {
			b.WriteString(Heading("Other add-ons (DLLs) it had loaded, not Windows' own") + "\n")
			for _, m := range p.Modules {
				st := Bad
				if m.Signature.Valid {
					st = Dim
				}
				b.WriteString("  " + Truncate(alerts.Visible(m.Path), Width()-6) + " " + st.Render("("+alerts.ModuleWord(m)+")") + "\n")
				if !m.Signature.Valid && m.SHA256 != "" {
					b.WriteString("    " + Fainter.Render("SHA-256 "+alerts.Visible(m.SHA256)) + "\n")
				}
			}
			if p.ModulesMore > 0 {
				b.WriteString(Fainter.Render(fmt.Sprintf("  …and %d more not listed", p.ModulesMore)) + "\n")
			}
		}
		if p.ModulesIncomplete {
			b.WriteString(wrap(Warn.Render(alerts.ModulesIncompleteWord+"."), 2) + "\n")
		}
		if len(p.Connections) > 0 {
			// What matters is anything talking to another machine; listening
			// sockets and connections to this PC itself are summarised.
			local := 0
			var order []string
			count := map[string]int{}
			for _, c := range p.Connections {
				r := c.Remote
				if r == "" || c.State == "LISTEN" || strings.HasPrefix(r, "0.0.0.0") || strings.HasPrefix(r, "[::]") ||
					strings.HasPrefix(r, "127.") || strings.HasPrefix(r, "[::1]") {
					local++
					continue
				}
				key := c.Proto + " " + r
				if count[key] == 0 {
					order = append(order, key)
				}
				count[key]++
			}
			var remote []string
			for i, k := range order {
				if i == 8 {
					remote = append(remote, Fainter.Render(fmt.Sprintf("  + %d more destinations", len(order)-8)))
					break
				}
				proto, addr, _ := strings.Cut(k, " ")
				line := "  " + Dim.Render(fmt.Sprintf("%-4s", proto)) + " → " + Bold.Render(addr)
				if n := count[k]; n > 1 {
					line += Fainter.Render(fmt.Sprintf("  ×%d", n))
				}
				remote = append(remote, line)
			}
			b.WriteString(Heading("Network at detection") + "\n")
			for _, l := range remote {
				b.WriteString(l + "\n")
			}
			switch {
			case len(remote) == 0:
				b.WriteString("  " + Good.Render("no open connections to other machines") + Fainter.Render(fmt.Sprintf("  (%d local; ones it had already closed aren't known)", local)) + "\n")
			case local > 0:
				b.WriteString(Fainter.Render(fmt.Sprintf("  + %d local or listening", local)) + "\n")
			}
		}
	}
	if lines := alerts.FileDetails(a); len(lines) > 0 {
		b.WriteString(Heading("Fingerprints and VirusTotal") + "\n")
		for _, l := range lines {
			b.WriteString(wrap(fileDetailStyle(l), 2) + "\n")
		}
	}
	if len(a.Verdict.Reasons) > 0 {
		b.WriteString(Heading("Why this severity") + "\n")
		for _, r := range a.Verdict.Reasons {
			lines := strings.Split(lipgloss.NewStyle().Width(w-4).Render(r), "\n")
			for i, l := range lines {
				mark := "  "
				if i == 0 {
					mark = Dim.Render(IconDot) + " "
				}
				b.WriteString("  " + mark + l + "\n")
			}
		}
	}
	if len(a.Actions) > 0 {
		b.WriteString(Heading("Response") + "\n")
		for _, r := range a.Actions {
			b.WriteString("  " + Check(r.OK, r.Action.Describe()) + "\n")
			if r.Detail != "" {
				b.WriteString(wrap(Fainter.Render(r.Detail), 4) + "\n")
			}
		}
		if a.LatencyMS > 0 {
			when := "after the read was logged"
			if a.Instant {
				// (Only one named while its open was still held never got a
				// byte; one found by who woke up may have read the bait's
				// fake contents first.)
				when = "after it opened the bait"
			}
			switch {
			case a.Kind == alerts.KindPoolClient || (len(a.Baits) > 0 && a.Baits[0].Access == "mine"):
				when = "after it logged in to mine"
			case len(a.Baits) > 0 && a.Baits[0].Access == "elevate":
				when = "after it went around the admin prompt"
			case a.Kind == alerts.KindClipper || (len(a.Baits) > 0 && a.Baits[0].Access == "swap"):
				when = "after it swapped the address"
			case a.Kind == alerts.KindPassword:
				when = "after it started"
			case a.Kind == alerts.KindDesktop:
				when = "after the app started"
			}
			b.WriteString("  " + Good.Render(fmt.Sprintf("%d ms", a.LatencyMS)) + Dim.Render(" "+when) + "\n")
		}
	}
	if line := notedLine(a); line != "" {
		b.WriteString("\n" + Dim.Render(line) + "\n")
	}
	if a.Status == "resolved" {
		b.WriteString("\n" + Good.Render(IconOK+" Resolved: "+a.Note) + "\n")
	} else if rows := alerts.NextSteps(a); len(rows) > 0 {
		b.WriteString(Heading("What now") + "\n" + indent(Cmd(rows), 2) + "\n")
	}
	// "Do these now": the background check's steps, or a critical catch's checklist,
	// with the ones ticked off (`aba alerts done`, the app's ticks).
	if steps, _ := alerts.Todo(a); len(steps) > 0 && (a.Status != "resolved" || len(a.Ticks) > 0 || (a.Findings != nil && len(a.Findings.Steps) > 0)) {
		title := "If you didn't cause this"
		if a.Findings != nil && len(a.Findings.Steps) > 0 && !a.Findings.Finished.IsZero() {
			title = "Do these now"
		}
		done := 0
		b.WriteString(Heading(title) + "\n")
		for i, s := range steps {
			mark := ""
			if a.Ticked(alerts.StepKey(s)) {
				mark, done = "(done) ", done+1
			}
			b.WriteString(lipgloss.NewStyle().PaddingLeft(5).Width(Width() - 2).Render(fmt.Sprintf("%d. %s%s", i+1, mark, s))[3:] + "\n")
		}
		b.WriteString("  " + Dim.Render(fmt.Sprintf("%d of %d done. ", done, len(steps))) + Hint("Tick one off:", "aba alerts done "+shortID(a.ID)+" <number>") + "\n")
	}
	return b.String()
}

func shortID(id string) string { return alerts.ShortID(id) }

func indent(s string, n int) string {
	pad := strings.Repeat(" ", n)
	return pad + strings.ReplaceAll(s, "\n", "\n"+pad)
}

// ---- live dashboard ----

type tickMsg time.Time

type statusModel struct {
	data StatusData
}

func (m statusModel) Init() tea.Cmd { return tick() }

func tick() tea.Cmd {
	return tea.Tick(2*time.Second, func(t time.Time) tea.Msg { return tickMsg(t) })
}

func (m statusModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "q", "esc", "ctrl+c":
			return m, tea.Quit
		case "r":
			m.data = LoadStatus()
		}
	case tickMsg:
		m.data = LoadStatus()
		return m, tick()
	case tea.WindowSizeMsg:
		return m, nil
	}
	return m, nil
}

func (m statusModel) View() string {
	return RenderStatus(m.data) + "\n" + Fainter.Render("  q quit · r refresh · live, updates every 2s") + "\n"
}

// RunDashboard shows the live dashboard (or a single snapshot without a TTY).
func RunDashboard(once bool) error {
	d := LoadStatus()
	if once || !IsTTY() {
		fmt.Print(RenderStatus(d))
		return nil
	}
	_, err := tea.NewProgram(statusModel{data: d}, tea.WithAltScreen()).Run()
	return err
}

// fileDetailStyle colours a line of alerts.FileDetails by what it says.
func fileDetailStyle(l string) string {
	t := strings.TrimSpace(l)
	switch {
	case strings.HasPrefix(t, "Known malware"):
		return Bad.Render(l)
	case strings.HasPrefix(t, "A few antiviruses"):
		return Warn.Render(l)
	case strings.HasPrefix(t, "VirusTotal  "), strings.HasPrefix(t, "Couldn't check"), strings.HasPrefix(t, "Not "):
		return Dim.Render(l)
	}
	return Plain.Render(l)
}

// Why an alert was only noted, for the list's second line ("" for nothing
// to add) and the alert's own page (notedLine). "It looks legitimate" is
// said only of a program ABA judged that way: never of one ABA ended
// because you said it wasn't yours (the blocklist), nor of a line about
// something put back, nor of a privacy heads-up (Windows test 2026-12-10).
func notedWhy(a *alerts.Alert) string {
	if a.Status != alerts.StatusNoted {
		return ""
	}
	switch a.Kind {
	case alerts.KindOffline:
		return "noted quietly: kept offline"
	case alerts.KindBlockedLaunch:
		return "ended at once: you said it wasn't yours"
	case alerts.KindPrivacy, alerts.KindRepair:
		return ""
	}
	return "noted quietly: looks legitimate"
}

func notedLine(a *alerts.Alert) string {
	if a.Status != alerts.StatusNoted {
		return ""
	}
	switch a.Kind {
	case alerts.KindOffline:
		return "Noted quietly: ABA keeps it offline because it runs from a folder you marked untrusted. Nothing waits for an answer."
	case alerts.KindBlockedLaunch:
		return "ABA ended it at once because you said it wasn't yours (Not mine), so it didn't interrupt you about it. Nothing waits for an answer."
	case alerts.KindPrivacy, alerts.KindRepair:
		return ""
	}
	return "Noted quietly: it looks legitimate, so ABA didn't interrupt you about it. Nothing waits for an answer."
}

// processLine is the Reader's process: its name and number, and that it had
// exited where it had; never "(pid 0)" for one ABA knows only by its file
// (a starter that had quit: no number to go by).
func processLine(name string, p *alerts.Process) string {
	switch {
	case p.PID == 0:
		return name + " (had exited)"
	case p.Exited:
		return fmt.Sprintf("%s (pid %d, had exited)", name, p.PID)
	}
	return fmt.Sprintf("%s (pid %d)", name, p.PID)
}
