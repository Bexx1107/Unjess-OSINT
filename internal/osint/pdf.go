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
		switch r {
		case '(', ')', '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '\t':
			b.WriteString("    ")
		case '–', '—':
			b.WriteByte('-')
		case '‘', '’':
			b.WriteByte('\'')
		case '“', '”':
			b.WriteByte('"')
		case '→':
			b.WriteString("->")
		// WinAnsi native Central European characters
		case 'Š':
			b.WriteString("\\212") // 0x8A
		case 'š':
			b.WriteString("\\232") // 0x9A
		case 'Ž':
			b.WriteString("\\216") // 0x8E
		case 'ž':
			b.WriteString("\\236") // 0x9E
		// Custom /Differences slots on WinAnsiEncoding for Slovenian/Croatian/Bosnian/Serbian
		case 'Č':
			b.WriteString("\\201") // 129
		case 'č':
			b.WriteString("\\215") // 141
		case 'Ć':
			b.WriteString("\\217") // 143
		case 'ć':
			b.WriteString("\\220") // 144
		case 'Đ':
			b.WriteString("\\235") // 157
		case 'đ':
			b.WriteString("\\244") // 164 (reassigned from currency sign)
		case '¤':
			b.WriteByte('?') // slot 164 is reassigned to /dcroat; avoid collision
		default:
			if r >= 32 && r < 127 {
				b.WriteRune(r)
			} else if r >= 160 && r <= 255 {
				fmt.Fprintf(&b, "\\%03o", r)
			} else {
				b.WriteByte('?')
			}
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
	const ceEnc = "<< /Type /Encoding /BaseEncoding /WinAnsiEncoding /Differences [ 129 /Ccaron 141 /ccaron 143 /Cacute 144 /cacute 157 /Dcroat 164 /dcroat ] >>"
	add("<< /Type /Catalog /Pages 2 0 R >>")                                                      // 1
	add("")                                                                                       // 2 (patched)
	add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding " + ceEnc + " >>")      // 3 F1
	add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding " + ceEnc + " >>") // 4 F2
	add("<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding " + ceEnc + " >>")        // 5 F3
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
