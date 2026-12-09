package osint

import (
	"bytes"
	"fmt"
	"strings"
)

// A small, dependency-free PDF writer: text only, built-in fonts, A4, with
// automatic wrapping and pagination. Enough for traceable reports.

type pdfStyle int

const (
	styleBody pdfStyle = iota
	styleH1
	styleH2
	styleMono
	styleSmall
	styleGap
)

type pdfLine struct {
	style pdfStyle
	text  string
}

type pdfDoc struct {
	title  string
	footer string
	lines  []pdfLine
}

const (
	pdfW, pdfH     = 595.0, 842.0
	pdfMargin      = 56.0
	pdfTopMargin   = 64.0
	pdfBottomLimit = 70.0
)

func (d *pdfDoc) add(style pdfStyle, text string) {
	var width int
	switch style {
	case styleH1:
		width = 52
	case styleH2:
		width = 74
	case styleMono:
		width = 90
	case styleSmall:
		width = 100
	case styleGap:
		d.lines = append(d.lines, pdfLine{styleGap, ""})
		return
	default:
		width = 88
	}
	for _, para := range strings.Split(text, "\n") {
		for _, l := range wrapText(para, width) {
			d.lines = append(d.lines, pdfLine{style, l})
		}
	}
}

func wrapText(s string, width int) []string {
	if len(s) == 0 {
		return []string{""}
	}
	var out []string
	for len([]rune(s)) > width {
		r := []rune(s)
		cut := width
		for i := width; i > width/2; i-- {
			if r[i] == ' ' {
				cut = i
				break
			}
		}
		out = append(out, strings.TrimRight(string(r[:cut]), " "))
		s = strings.TrimLeft(string(r[cut:]), " ")
	}
	return append(out, s)
}

func styleMetrics(s pdfStyle) (font string, size, leading float64) {
	switch s {
	case styleH1:
		return "F2", 16, 22
	case styleH2:
		return "F2", 11.5, 17
	case styleMono:
		return "F3", 8.2, 11
	case styleSmall:
		return "F1", 8, 11
	case styleGap:
		return "F1", 10, 7
	}
	return "F1", 9.6, 13
}

func pdfEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '(' || r == ')' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\t':
			b.WriteString("    ")
		case r >= 32 && r < 127:
			b.WriteRune(r)
		case r == '–' || r == '—':
			b.WriteByte('-')
		case r == '‘' || r == '’':
			b.WriteByte('\'')
		case r == '“' || r == '”':
			b.WriteByte('"')
		case r == '→':
			b.WriteString("->")
		case r >= 160 && r <= 255:
			fmt.Fprintf(&b, "\\%03o", r)
		default:
			b.WriteByte('?')
		}
	}
	return b.String()
}

// render lays the document out and returns the PDF bytes.
func (d *pdfDoc) render() []byte {
	var pages [][]pdfLine
	var cur []pdfLine
	y := pdfH - pdfTopMargin
	for _, l := range d.lines {
		_, _, lead := styleMetrics(l.style)
		if y-lead < pdfBottomLimit {
			pages = append(pages, cur)
			cur, y = nil, pdfH-pdfTopMargin
		}
		cur = append(cur, l)
		y -= lead
	}
	pages = append(pages, cur)

	var objs [][]byte
	add := func(s string) int { objs = append(objs, []byte(s)); return len(objs) }
	add("<< /Type /Catalog /Pages 2 0 R >>")                                                      // 1
	add("")                                                                                       // 2 (patched)
	add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")      // 3 F1
	add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>") // 4 F2
	add("<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")        // 5 F3
	var kids []string
	for i, pg := range pages {
		var cs bytes.Buffer
		y := pdfH - pdfTopMargin
		for _, l := range pg {
			font, size, lead := styleMetrics(l.style)
			y -= lead
			if l.text == "" {
				continue
			}
			fmt.Fprintf(&cs, "BT /%s %.1f Tf %.1f %.1f Td (%s) Tj ET\n", font, size, pdfMargin, y+lead-size, pdfEscape(l.text))
		}
		foot := fmt.Sprintf("%s    page %d of %d", d.footer, i+1, len(pages))
		fmt.Fprintf(&cs, "BT /F1 7.5 Tf %.1f 36 Td (%s) Tj ET\n", pdfMargin, pdfEscape(foot))
		content := add(fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", cs.Len(), cs.String()))
		page := add(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.0f %.0f] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents %d 0 R >>", pdfW, pdfH, content))
		kids = append(kids, fmt.Sprintf("%d 0 R", page))
	}
	objs[1] = []byte(fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), len(pages)))
	info := add(fmt.Sprintf("<< /Title (%s) /Producer (Unjess OSINT harness) >>", pdfEscape(d.title)))

	var out bytes.Buffer
	out.WriteString("%PDF-1.4\n")
	offsets := make([]int, len(objs))
	for i, o := range objs {
		offsets[i] = out.Len()
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, off := range offsets {
		fmt.Fprintf(&out, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, info, xref)
	return out.Bytes()
}
