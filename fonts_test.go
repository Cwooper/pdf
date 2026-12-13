package pdf

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
	"time"
)

// fontPage returns a one-page reader whose page shows content with font
// /F1, the font dictionary given, and extra objects numbered from 6.
func fontPage(t *testing.T, content, font string, extra ...string) *Reader {
	t.Helper()
	return openPDF(t, pagePDF("/Resources << /Font << /F1 5 0 R >> >>", append([]string{flateObj(content), font}, extra...)...))
}

// TestCmapDestinationCap verifies that a ToUnicode destination longer than
// the 512 bytes the CMap format allows is not kept.
func TestCmapDestinationCap(t *testing.T) {
	const space = "1 begincodespacerange <00> <ff> endcodespacerange "
	at := "<" + strings.Repeat("0041", 256) + ">"
	over := "<" + strings.Repeat("0041", 257) + ">"
	tests := []struct {
		name, cmap, want string
	}{
		{"bfchar at cap", space + "1 beginbfchar <01> " + at + " endbfchar", strings.Repeat("A", 256)},
		{"bfchar over cap", space + "1 beginbfchar <01> " + over + " endbfchar", string(noRune)},
		{"bfrange at cap", space + "1 beginbfrange <01> <02> " + at + " endbfrange", strings.Repeat("A", 256)},
		{"bfrange over cap", space + "1 beginbfrange <01> <02> " + over + " endbfrange", string(noRune)},
		{"bfrange array over cap", space + "1 beginbfrange <01> <02> [" + over + " <0042>] endbfrange", string(noRune)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := readCmap(rawStream(tt.cmap))
			if m == nil {
				t.Fatal("readCmap returned nil")
			}
			if got := m.Decode("\x01"); got != tt.want {
				t.Errorf("Decode = %d runes %.20q, want %d runes", len([]rune(got)), got, len([]rune(tt.want)))
			}
		})
	}
}

// TestCmapSharedDestination verifies that a bfrange destination array
// shared through def is not scanned again for each range naming it.
func TestCmapSharedDestination(t *testing.T) {
	const ranges = 4000
	cm := "1 begincodespacerange <0000> <ffff> endcodespacerange <<>> begin /D [" +
		strings.Repeat("<0041> ", 1<<16) + "] def " + strings.Repeat("1 beginbfrange <0000> <ffff> D endbfrange ", ranges)
	start := time.Now()
	if m := readCmap(rawStream(cm)); m == nil || m.Decode("\x00\x05") != "A" {
		t.Errorf("readCmap did not map <0005> through the shared array")
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("parsing %d ranges sharing one array took %v", ranges, d)
	}
}

// TestDecodeBoundedByGlyphCap verifies that text decoding stops near the
// page's glyph cap instead of expanding a whole string first: every code
// below maps to 256 runes, so the string decodes to 64 times the cap.
func TestDecodeBoundedByGlyphCap(t *testing.T) {
	cm := "1 begincodespacerange <00> <ff> endcodespacerange 1 beginbfchar <01> <" + strings.Repeat("0041", 256) + "> endbfchar"
	content := "BT /F1 12 Tf (" + strings.Repeat("\x01", maxPageGlyphs/4) + ") Tj ET"
	r := fontPage(t, content, "<< /Type /Font /Subtype /Type1 /BaseFont /X /ToUnicode 6 0 R >>", flateObj(cm))
	p := r.Page(1)
	limit := uint64(64 << 20)

	content1 := func(p Page) func() {
		return func() { mustPanic(t, "glyphs", func() { p.Content() }) }
	}
	// Content keeps a Text per glyph up to the cap however they decode.
	base := allocated(content1(pageWithContent("BT (" + strings.Repeat("A", maxPageGlyphs+1) + ") Tj ET")))
	if got := allocated(content1(p)); got > base+limit {
		t.Errorf("Content allocated %d MB, %d MB for the cap in plain bytes", got>>20, base>>20)
	}
	var err error
	if got := allocated(func() { _, err = p.GetPlainText(nil) }); got > limit || err == nil {
		t.Errorf("GetPlainText allocated %d MB, err %v; want the glyph cap reported", got>>20, err)
	}
	if got := allocated(func() { _, err = p.GetTextByRow() }); got > limit || err == nil {
		t.Errorf("GetTextByRow allocated %d MB, err %v; want the glyph cap reported", got>>20, err)
	}
}

// TestCmapLookupScales verifies that decoding a code does not scan every
// entry of the cmap, which 30 KB of input can fill with millions of codes.
func TestCmapLookupScales(t *testing.T) {
	var cm strings.Builder
	cm.WriteString("1 begincodespacerange <000000> <ffffff> endcodespacerange\n")
	const blocks = 60
	for b := range blocks {
		cm.WriteString("1000 beginbfchar\n")
		for i := range 1000 {
			fmt.Fprintf(&cm, "<01%04x> <0041>\n", b*1000+i)
		}
		cm.WriteString("endbfchar\n1000 beginbfrange\n")
		for i := range 1000 {
			fmt.Fprintf(&cm, "<02%04x> <02%04x> <0042>\n", b*1000+i, b*1000+i)
		}
		cm.WriteString("endbfrange\n")
	}
	m := readCmap(rawStream(cm.String()))
	if m == nil {
		t.Fatal("readCmap returned nil")
	}
	codes := strings.Repeat("\x03\x00\x00", 20000)
	start := time.Now()
	if got := m.Decode(codes); got != strings.Repeat(string(noRune), 20000) {
		t.Errorf("Decode = %.20q, want only replacement characters", got)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("decoding 20000 codes against %d entries took %v", 2*blocks*1000, d)
	}
}

// TestCmapLookup verifies how codes resolve against a cmap's entries:
// bfchar before bfrange, the first of duplicate bfchar entries, and a code
// inside a range nested in another.
func TestCmapLookup(t *testing.T) {
	const cm = "4 begincodespacerange <00> <3f> <20> <5f> <66> <01> <8000> <ffff> endcodespacerange\n" +
		"1 begincodespacerange <68> <7f> endcodespacerange\n" +
		"2 beginbfchar <05> <0058> <05> <0059> endbfchar\n" +
		"1 beginbfchar <05> <005a> endbfchar\n" +
		"3 beginbfrange <00> <7f> <0061> <20> <21> [<0031> <0032>] <8000> <8001> <0041> endbfrange\n"
	m := readCmap(rawStream(cm))
	if m == nil {
		t.Fatal("readCmap returned nil")
	}
	tests := []struct{ in, want string }{
		{"\x05", "Y"},      // the first bfchar of a block is popped last
		{"\x01", "b"},      // outer range
		{"\x21", "2"},      // inner range
		{"\x22", "\u0083"}, // outer range past the inner one
		{"\x80\x01", "B"},
		{"\x50", "\u00b1"}, // overlapping codespace ranges
		{"\x64", "\ufffd"}, // between codespace ranges
		{"\x02", "c"},      // before an inverted codespace range
	}
	for _, tt := range tests {
		if got := m.Decode(tt.in); got != tt.want {
			t.Errorf("Decode(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// TestCmapEntryCap verifies that a cmap holding more entries than a full
// CID table needs is refused, and that entries no code can match, 72 bytes
// each for 6 bytes of input, are not kept.
func TestCmapEntryCap(t *testing.T) {
	block := func(n int) string {
		var b strings.Builder
		fmt.Fprintf(&b, "%d beginbfchar\n", n)
		for i := range n {
			fmt.Fprintf(&b, "<%06x> <0041>\n", i)
		}
		b.WriteString("endbfchar\n")
		return b.String()
	}
	if m := readCmap(rawStream(block(maxCmapEntries))); m == nil {
		t.Error("readCmap refused a cmap at the entry cap")
	}
	if m := readCmap(rawStream(block(maxCmapEntries) + "1 beginbfchar <ffffff> <0041> endbfchar")); m != nil {
		t.Error("readCmap kept a cmap past the entry cap")
	}
	junk := "80000 beginbfrange " + strings.Repeat("()()()", 80000) + " endbfrange\n" +
		"100000 beginbfchar " + strings.Repeat("()()", 100000) + " endbfchar\n"
	m := readCmap(rawStream(strings.Repeat(junk, 3)))
	if m == nil || len(m.bfchar)+len(m.bfrange) != 0 {
		t.Errorf("readCmap kept unmatchable entries")
	}
}

// TestDifferencesTable verifies that a font's /Differences array is read
// once, not once per byte shown.
func TestDifferencesTable(t *testing.T) {
	const entries, shown = 200000, 2000
	r := fontPage(t, "BT /F1 12 Tf ("+strings.Repeat("B", shown)+") Tj ET",
		"<< /Type /Font /Subtype /Type1 /BaseFont /X /Encoding << /Differences 6 0 R >> >>",
		"[0 "+strings.Repeat("/q0 ", entries)+"]")
	start := time.Now()
	text, err := r.Page(1).GetPlainText(nil)
	if err != nil || text != "\n"+strings.Repeat("B", shown) {
		t.Errorf("GetPlainText = %.20q, %v", text, err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("showing %d bytes against %d differences took %v", shown, entries, d)
	}
}

// TestDifferences verifies how a /Differences array maps codes.
func TestDifferences(t *testing.T) {
	diff := array{
		name("Alpha"), // before any code
		int64(65), name("Beta"), name("NotAGlyphName"), name("Gamma"),
		int64(66), name("Delta"),
		int64(66), name("Alpha"), // the last name for a code wins
		int64(300), name("Alpha"), int64(-1), name("Alpha"),
	}
	enc := (&Font{V: testValue(dict{name("Encoding"): dict{name("Differences"): diff}})}).Encoder()
	if got, want := enc.Decode("\x00ABCD"), "\x00\u0392\u0391\u0393D"; got != want {
		t.Errorf("Decode = %q, want %q", got, want)
	}
}

// fontDescriptor flags a fixture's font symbolic, and lets pdf.js, poppler,
// and MuPDF open it.
const fontDescriptor = "<< /Type /FontDescriptor /FontName /X /Flags 4 /FontBBox [0 0 1000 1000] /ItalicAngle 0 /Ascent 800 /Descent -200 /CapHeight 700 /StemV 80 >>"

// simpleFontText returns the text of the codes in hex, shown in font.
func simpleFontText(t *testing.T, font, hex string) string {
	t.Helper()
	return contentText(fontPage(t, "BT /F1 12 Tf 72 700 Td <"+hex+"> Tj ET", font).Page(1))
}

// TestUniGlyphNames verifies that /Differences reads the uniXXXX and
// uXXXX to uXXXXXX glyph names of the Adobe Glyph List specification as
// their code points, in the forms pdf.js reads.
func TestUniGlyphNames(t *testing.T) {
	for _, tc := range []struct{ name, descriptor string }{
		{"nonsymbolic", ""},
		{"symbolic", " /FontDescriptor " + fontDescriptor},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := simpleFontText(t, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica"+tc.descriptor+
				" /Encoding << /Type /Encoding /Differences [1 /uni0053 /uni0063 /u0061 /uni006E /u1D11E] >> >>", "0102030405")
			if want := "Scan" + string(rune(0x1D11E)); got != want {
				t.Errorf("text = %q, want %q", got, want)
			}
		})
	}
	for name, want := range map[string]rune{
		"u10FFFF":     0x10FFFF,
		"universal":   0x2200, // a listed name first
		"uni006e":     0,      // lower-case digits
		"uniD800":     0,      // a surrogate
		"u110000":     0,
		"u061":        0,
		"u0000061":    0,
		"uni00530063": 0,
	} {
		if got := glyphRune(name); got != want {
			t.Errorf("glyphRune(%q) = %U, want %U", name, got, want)
		}
	}
}

// TestSuffixedGlyphNames verifies that /Differences reads a glyph name as
// the Adobe Glyph List specification does, as poppler reads it and pdf.js
// its suffixes: the suffix after a period names a variant of the same
// character, and underscores join the characters of a ligature, which then
// share the code's width.
func TestSuffixedGlyphNames(t *testing.T) {
	r := fontPage(t, "BT /F1 10 Tf <e1e2e3e4e5e6> Tj ET", "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica"+
		" /FirstChar 225 /LastChar 230 /Widths [500 500 500 500 600 600]"+
		" /Encoding << /Type /Encoding /Differences [225 /one.oldstyle /zero.os /eacute.sc /c.sc /f_f_i /T_h.alt] >> >>")
	if got, want := glyphXs(r.Page(1)), `"1"@0.00 "0"@5.00 "é"@10.00 "c"@15.00 "f"@20.00 "f"@22.00 "i"@24.00 "T"@26.00 "h"@29.00`; got != want {
		t.Errorf("glyphs = %s, want %s", got, want)
	}
	long := strings.Repeat("a_", 63) + "a"
	for name, want := range map[string]string{
		"uni0041_u0042.swash": "AB",
		"a_":                  "a",
		"T_nosuchglyph_h":     "Th",
		"nosuchglyph":         "",
		".notdef":             "",
		long:                  strings.Repeat("a", 64),
		long + "_a":           "", // longer than a name may be
	} {
		if got := string(glyphText(nil, name)); got != want {
			t.Errorf("glyphText(%q) = %q, want %q", name, got, want)
		}
	}
	// Each character of a ligature counts against the page's glyphs.
	flood := fontPage(t, "BT /F1 10 Tf ("+strings.Repeat("A", maxPageGlyphs/64+1)+") Tj ET",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding << /Type /Encoding /Differences [65 /"+long+"] >> >>")
	mustPanic(t, "glyphs", func() { flood.Page(1).Content() })
	if _, err := flood.Page(1).GetPlainText(nil); err == nil || !strings.Contains(err.Error(), "glyphs") {
		t.Errorf("GetPlainText: got %v, want the page glyph cap", err)
	}
}

// TestUnreadGlyphNames verifies differences' reading of names that name no
// character.
func TestUnreadGlyphNames(t *testing.T) {
	const toUnicode = "1 begincodespacerange <00> <ff> endcodespacerange 1 beginbfchar <48> <0048> endbfchar"
	type3 := func(entries string) string {
		return "<< /Type /Font /Subtype /Type3 /FontBBox [0 0 1 1] /FontMatrix [0.001 0 0 0.001 0 0] /CharProcs << >> " + entries + " >>"
	}
	helvetica := func(encoding string) string {
		return "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding << /Type /Encoding " + encoding + " >> >>"
	}
	for _, tc := range []struct {
		name, font, hex, want string
		extra                 []string
	}{
		// pdfTeX names the glyphs of a bitmap font by their codes, which T1
		// encoding places as Latin-1 does for these letters.
		{"a Type3 font's code names", type3("/Encoding << /Differences [72 /a72 225 /a225 232 /a232] >>"), "56e1636c617620 48e8", "Václav Hè", nil},
		{"over a named encoding", type3("/Encoding << /BaseEncoding /MacRomanEncoding /Differences [225 /a225] >>"), "e1e9", "áÈ", nil},
		{"no Differences", type3("/Encoding << /Type /Encoding >>"), "e1e9", "ÆØ", nil},
		{"under a ToUnicode without the code", type3("/Encoding << /Differences [225 /a225] >> /ToUnicode 6 0 R"), "48e1", "Há", []string{streamObj(toUnicode)}},
		{"a number that is the code, named encoding", helvetica("/BaseEncoding /WinAnsiEncoding /Differences [128 /c128 150 /c150 /C151.alt]"), "809697", "\u20ac\u2013\u2014", nil},
		{"where the named encoding has no character", helvetica("/BaseEncoding /WinAnsiEncoding /Differences [129 /c129]"), "81", "\u0081", nil},
		{"a number that is the code, no named encoding", helvetica("/Differences [225 /c225]"), "e1", "á", nil},
		{"a number that is not the code", helvetica("/BaseEncoding /WinAnsiEncoding /Differences [200 /c65 /G42 /g0043 /C068.alt]"), "c8c9cacb", "ABCD", nil},
		{"hexadecimal C names", helvetica("/BaseEncoding /WinAnsiEncoding /Differences [128 /c80 200 /c41 /c4A]"), "80c8c9", "\u20acAJ", nil},
		{"no number", helvetica("/BaseEncoding /WinAnsiEncoding /Differences [128 /c0 /G0 /cxyz /c1280 /g80 /gD800]"), "808182838485", "\u0080\u0081\u0082\u0083\u0084\u0085", nil},
		{".notdef", helvetica("/BaseEncoding /WinAnsiEncoding /Differences [128 /.notdef]"), "80", "\u20ac", nil},
		{"the last name for a code, read or not", helvetica("/Differences [65 /a65 65 /Beta 66 /Beta 66 /a66 164 /a164 164 /.notdef]"), "4142a4", "\u0392B\u2044", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := fontPage(t, "BT /F1 12 Tf 72 700 Td <"+tc.hex+"> Tj ET", tc.font, tc.extra...).Page(1)
			if got := contentText(p); got != tc.want {
				t.Errorf("Content text = %q, want %q", got, tc.want)
			}
			if got, err := p.GetPlainText(nil); err != nil || got != "\n"+tc.want {
				t.Errorf("GetPlainText = %q, %v; want %q", got, err, "\n"+tc.want)
			}
		})
	}
}

// cidFont returns a CIDFontType2 dictionary in the Adobe character
// collection ordering, with entries added.
func cidFont(ordering, entries string) string {
	return "<< /Type /Font /Subtype /CIDFontType2 /BaseFont /X /CIDSystemInfo << /Registry (Adobe) /Ordering (" + ordering +
		") /Supplement 0 >> /FontDescriptor " + fontDescriptor + " " + entries + " >>"
}

// cmapObj returns an embedded CMap stream object holding body.
func cmapObj(body string) string {
	return fmt.Sprintf("<< /Type /CMap /CMapName /X /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /Length %d >>\nstream\n%s\nendstream", len(body), body)
}

// TestType0WithoutToUnicode verifies each branch of type0Encoding's rule for
// a font with no ToUnicode that maps a code.
func TestType0WithoutToUnicode(t *testing.T) {
	const (
		junk     = "\x9e\x07)\xd3q\x81\x00\xfa\xc4\x1b" // a stray ")", as in pdf.js issue8061.pdf
		empty    = "1 begincodespacerange <0000> <ffff> endcodespacerange"
		rejected = empty + " endbfchar"
		oneByte  = "1 begincodespacerange <00> <ff> endcodespacerange"
		fact     = "<0046006100630074003a>"

		twoByteCMap = empty + " 1 begincidrange <0000> <ffff> 0 endcidrange"
		mixedCMap   = "2 begincodespacerange <00> <7f> <8000> <ffff> endcodespacerange 1 begincidrange <00> <7f> 0 endcidrange"
		noCodeCMap  = "/Identity-H usecmap"
	)
	identity, japan, gb := cidFont("Identity", "/DW 500"), cidFont("Japan1", "/DW 500"), cidFont("GB1", "/DW 500")
	for _, tc := range []struct{ name, entries, descendant, toUnicode, cmap, codes, want string }{
		{"no ToUnicode", "/Encoding /Identity-H", identity, "", "", "<00410042>", "AB"},
		{"no ToUnicode, Identity-V", "/Encoding /Identity-V", identity, "", "", "<00410042>", "AB"},
		{"ToUnicode a name, Encoding a CMap stream", "/Encoding 7 0 R /ToUnicode /Identity-H", identity, "", twoByteCMap, "<00410042>", "AB"},
		{"a junk ToUnicode", "/Encoding /Identity-H /ToUnicode 6 0 R", identity, junk, "", fact, "Fact:"},
		{"a ToUnicode that maps no code", "/Encoding /Identity-H /ToUnicode 6 0 R", identity, empty, "", fact, "Fact:"},
		{"a ToUnicode the parser rejects", "/Encoding /Identity-H /ToUnicode 6 0 R", identity, rejected, "", fact, "Fact:"},
		{"a surrogate and a code past the codespace", "/Encoding /Identity-H", identity, "", "", "<d8000041 42>", "\ufffdA\ufffd"},
		{"an embedded CMap of one- and two-byte codes", "/Encoding 7 0 R", identity, "", mixedCMap, "<61 8041 62 ff>", "a\u8041b\ufffd"},
		{"an embedded CMap with no codespace", "/Encoding 7 0 R", identity, "", noCodeCMap, "<00410042>", "AB"},
		{"an Adobe CJK collection", "/Encoding /Identity-H /ToUnicode 6 0 R", japan, empty, "", "<0b700b71>", "\ufffd\ufffd"},
		{"an Adobe CJK collection, a one-byte codespace", "/Encoding /Identity-H /ToUnicode 6 0 R", japan, oneByte, "", "<0b700b71>", "\ufffd\ufffd"},
		{"an Adobe CJK collection, no ToUnicode", "/Encoding /Identity-V", japan, "", "", "<0b700b71>", "\ufffd\ufffd"},
		{"an Adobe CJK collection, ToUnicode the name Identity-H", "/Encoding /Identity-H /ToUnicode /Identity-H", japan, "", "", "<0b70>", "\u0b70"},
		{"an Adobe CJK collection, an embedded CMap", "/Encoding 7 0 R", japan, "", mixedCMap, "<e0e0e0 636d>", "\ufffd\ufffd\ufffdcm"},
		{"UniGB-UCS2-H under a junk ToUnicode", "/Encoding /UniGB-UCS2-H /ToUnicode 6 0 R", gb, junk, "", "<4e2d6587>", "中文"},
		{"GBK-EUC-H under a ToUnicode that maps no code", "/Encoding /GBK-EUC-H /ToUnicode 6 0 R", gb, empty, "", "<d6d0cec4>", "中文"},
		{"another predefined CMap", "/Encoding /90ms-RKSJ-H", japan, "", "", "<4142>", "AB"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := fontPage(t, "BT /F1 12 Tf "+tc.codes+" Tj ET",
				"<< /Type /Font /Subtype /Type0 /BaseFont /X "+tc.entries+" /DescendantFonts ["+tc.descendant+"] >>",
				streamObj(tc.toUnicode), cmapObj(tc.cmap)).Page(1)
			if got := contentText(p); got != tc.want {
				t.Errorf("Content text = %q, want %q", got, tc.want)
			}
			// Bytes kept as they are may not be UTF-8.
			if got, err := p.GetPlainText(nil); err != nil || string([]rune(got)) != "\n"+tc.want {
				t.Errorf("GetPlainText = %q, %v; want %q", got, err, "\n"+tc.want)
			}
		})
	}
	// Each code is one glyph, advancing by the width of one.
	r := fontPage(t, "BT /F1 12 Tf <61 8041 62> Tj ET", "<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding 7 0 R /DescendantFonts ["+identity+"] >>",
		streamObj(""), cmapObj(mixedCMap))
	if got, want := glyphXs(r.Page(1)), `"a"@0.00 "聁"@6.00 "b"@12.00`; got != want {
		t.Errorf("glyphs = %s, want %s", got, want)
	}
}

// glyphXs returns each Text of p as its string and X, to 0.01 pt.
func glyphXs(p Page) string {
	var b strings.Builder
	for _, tx := range p.Content().Text {
		fmt.Fprintf(&b, "%q@%.2f ", tx.S, math.Round(tx.X*100)/100+0)
	}
	return strings.TrimSpace(b.String())
}

// TestOddToUnicodeDestination verifies that a ToUnicode destination of odd
// length reads as if its leading zero byte were there: a Canon driver writes
// <48> for U+0048.
func TestOddToUnicodeDestination(t *testing.T) {
	for _, tc := range []struct{ name, encoding, cmap string }{
		{"a range, no Encoding", "", "1 beginbfrange <00> <7f> <00> endbfrange"},
		{"chars and a range, WinAnsiEncoding", " /Encoding /WinAnsiEncoding",
			"2 beginbfchar <48> <48> <65> <65> endbfchar 1 beginbfrange <66> <7f> <66> endbfrange"},
		{"an array", "", "1 beginbfrange <48> <48> [<48>] endbfrange 3 beginbfchar <65> <65> <6c> <6c> <6f> <6f> endbfchar"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := fontPage(t, "BT /F1 12 Tf 72 700 Td (Hello) Tj ET", "<< /Type /Font /Subtype /TrueType /BaseFont /Arial"+tc.encoding+" /ToUnicode 6 0 R >>",
				streamObj("/CIDInit /ProcSet findresource begin 12 dict begin begincmap /CMapName /X def /CMapType 2 def "+
					"1 begincodespacerange <00> <ff> endcodespacerange "+tc.cmap+" endcmap CMapName currentdict /CMap defineresource pop end end"))
			if got := contentText(r.Page(1)); got != "Hello" {
				t.Errorf("text = %q, want %q", got, "Hello")
			}
		})
	}
	if got := string(appendDst(nil, "l\x00l")); got != "ll" {
		t.Errorf("three bytes read as %q, want %q", got, "ll")
	}
}

// TestCIDFontWidths verifies that glyphs of a Type0 font advance by the
// widths of its descendant font, /W in both its forms and /DW for the rest.
func TestCIDFontWidths(t *testing.T) {
	const cm = "1 begincodespacerange <0000> <ffff> endcodespacerange " +
		"1 beginbfrange <0001> <0005> <0041> endbfrange " +
		"2 beginbfchar <0006> <00660069> <0007> <> endbfchar"
	type glyph struct {
		S    string
		X, W float64
	}
	tests := []struct {
		name, descendant string
		want             []glyph
	}{
		{"W and DW", "<< /Type /Font /Subtype /CIDFontType2 /W [1 [500 600] 3 4 700 6 [800]] /DW 300 >>", []glyph{
			{"A", 0, 5}, {"B", 5, 6}, {"C", 11, 7}, {"D", 18, 7}, {"E", 25, 3},
			{"f", 28, 4}, {"i", 32, 4}, {"A", 36 + 3, 5},
		}},
		{"no DW", "<< /Type /Font /Subtype /CIDFontType2 >>", []glyph{
			{"A", 0, 10}, {"B", 10, 10}, {"C", 20, 10}, {"D", 30, 10}, {"E", 40, 10},
			{"f", 50, 5}, {"i", 55, 5}, {"A", 70, 10},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := fontPage(t, "BT /F1 10 Tf <0001000200030004000500060007 0001> Tj ET",
				"<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H /DescendantFonts [7 0 R] /ToUnicode 6 0 R >>",
				streamObj(cm), tt.descendant)
			var got []glyph
			for _, tx := range r.Page(1).Content().Text {
				got = append(got, glyph{tx.S, tx.X, tx.W})
			}
			if fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Errorf("got  %v\nwant %v", got, tt.want)
			}
		})
	}
	// The newline ending a TJ is not a code of the font and takes no width.
	t.Run("TJ end", func(t *testing.T) {
		r := fontPage(t, "BT /F1 10 Tf [<0001>] TJ <0002> Tj ET",
			"<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H /DescendantFonts [7 0 R] /ToUnicode 6 0 R >>",
			streamObj(cm), tests[0].descendant)
		var got []glyph
		for _, tx := range r.Page(1).Content().Text {
			got = append(got, glyph{tx.S, tx.X, tx.W})
		}
		if want := []glyph{{"A", 0, 5}, {"\n", 5, 0}, {"B", 5, 6}}; fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("got  %v\nwant %v", got, want)
		}
	})
}

// TestCIDWidthsShared verifies that Type0 fonts sharing a descendant font
// share its widths, and that a font from Page.Font reads them once rather
// than on every Width call.
func TestCIDWidthsShared(t *testing.T) {
	const fonts = 64
	var names, content strings.Builder
	content.WriteString("BT ")
	objs := []string{"", "<< /Type /Font /Subtype /CIDFontType2 /W [0 [" + strings.Repeat("500 ", maxCIDWidths) + "]] >>"}
	for i := range fonts {
		fmt.Fprintf(&names, "/F%d %d 0 R ", i, 6+i)
		fmt.Fprintf(&content, "/F%d 10 Tf <0001> Tj ", i)
		objs = append(objs, "<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H /DescendantFonts [5 0 R] >>")
	}
	objs[0] = flateObj(content.String() + "ET")
	r := openPDF(t, pagePDF("/Resources << /Font << "+names.String()+">> >>", objs...))
	var text []Text
	if got := allocated(func() { text = r.Page(1).Content().Text }); got > 32<<20 {
		t.Errorf("Content allocated %d MB", got>>20)
	}
	if len(text) != fonts || text[fonts-1].X != 5*(fonts-1) {
		t.Fatalf("Content shows %d glyphs; want %d, the last code at X %d", len(text), fonts, 5*(fonts-1))
	}
	f := r.Page(1).Font("F0")
	var w float64
	if got := allocated(func() {
		for range 100 {
			w = f.Width(1)
		}
	}); got > 16<<20 || w != 500 {
		t.Errorf("100 calls to Width allocated %d MB, width %v; want 500", got>>20, w)
	}
}

// TestPlainTextFontsPerPage verifies that GetPlainText decodes each page
// with the fonts that page defines, though pages name them alike.
func TestPlainTextFontsPerPage(t *testing.T) {
	cmap := func(dst string) string {
		return streamObj("1 begincodespacerange <00> <ff> endcodespacerange 1 beginbfchar <01> <" + dst + "> endbfchar")
	}
	r := openPDF(t, buildPDF(
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R 4 0 R 5 0 R] /Count 3 >>",
		"<< /Type /Page /Parent 2 0 R /Contents 6 0 R /Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /ToUnicode 9 0 R >> >> >> >>",
		"<< /Type /Page /Parent 2 0 R /Contents 6 0 R /Resources << /Font << /F1 7 0 R >> >> >>",
		"<< /Type /Page /Parent 2 0 R /Contents 6 0 R /Resources << /Font << /F1 8 0 R >> >> >>",
		streamObj("BT /F1 12 Tf (\001) Tj ET"),
		"<< /Type /Font /Subtype /Type1 /ToUnicode 10 0 R >>",
		"<< /Type /Font /Subtype /Type1 /ToUnicode 11 0 R >>",
		cmap("0058"), cmap("0059"), cmap("005a"),
	))
	rd, err := r.GetPlainText()
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	b.ReadFrom(rd)
	if got := b.String(); got != "\nX\nY\nZ" {
		t.Errorf("GetPlainText = %q, want %q", got, "\nX\nY\nZ")
	}
}

// TestFontsParsedOncePerReader verifies that pages sharing a font object
// share its parsed widths.
func TestFontsParsedOncePerReader(t *testing.T) {
	const pages = 100
	w := "[0 [" + strings.Repeat("500 ", maxCIDWidths) + "]]"
	var kids strings.Builder
	objs := []string{
		"<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H /DescendantFonts [4 0 R] >>",
		"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /X /W " + w + " >>",
		flateObj("BT /F1 12 Tf <00010002> Tj ET"),
	}
	for i := range pages {
		fmt.Fprintf(&kids, "%d 0 R ", 6+i)
		objs = append(objs, "<< /Type /Page /Parent 2 0 R /Contents 5 0 R >>")
	}
	root := fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d /Resources << /Font << /F1 3 0 R >> >> >>", kids.String(), pages)
	r := openPDF(t, pageTreePDF(root, objs...))
	first := allocated(func() { r.Page(1).Content() })
	rest := allocated(func() {
		for i := 2; i <= pages; i++ {
			if got := r.Page(i).Content().Text; len(got) != 2 || got[1].X-got[0].X != 6 {
				t.Fatalf("page %d texts %v, want two codes 6 apart", i, got)
			}
		}
	})
	if rest > first {
		t.Errorf("pages 2 to %d allocated %d KB, page 1 %d KB", pages, rest>>10, first>>10)
	}
}

// TestSimpleFontEncodingOrder verifies the order a simple font's codes
// decode in: ToUnicode first, then the base encoding with /Differences over
// it, then the font's default encoding.
func TestSimpleFontEncodingOrder(t *testing.T) {
	cmap := func(entries string) string {
		return streamObj("1 begincodespacerange <00> <ff> endcodespacerange " + entries)
	}
	tests := []struct {
		name, font, show, want string
		extra                  []string
	}{
		{"differences over a named base", "<< /Subtype /Type1 /Encoding << /BaseEncoding /WinAnsiEncoding /Differences [65 /Beta] >> >>",
			"A\x93B\x97", "\u0392\u201cB\u2014", nil},
		{"ToUnicode over unnamed glyphs", "<< /Subtype /Type1 /Encoding << /Differences [1 /g3 /g4] >> /ToUnicode 6 0 R >>",
			"\x01\x02", "Th", []string{cmap("2 beginbfchar <01> <0054> <02> <0068> endbfchar")}},
		{"ToUnicode over a named encoding", "<< /Subtype /TrueType /Encoding /WinAnsiEncoding /ToUnicode 6 0 R >>",
			"AB\x93", "ZB\u201c", []string{cmap("1 beginbfchar <41> <005a> endbfchar")}},
		{"ToUnicode in a two-byte codespace", "<< /Subtype /Type1 /ToUnicode 6 0 R >>",
			"AB", "XB", []string{streamObj("1 begincodespacerange <0000> <ffff> endcodespacerange 1 beginbfchar <0041> <0058> endbfchar")}},
		{"an unusable ToUnicode destination", "<< /Subtype /TrueType /Encoding /WinAnsiEncoding /ToUnicode 6 0 R >>",
			"A\x93", "A\u201c", []string{cmap("1 beginbfrange <93> <93> [1] endbfrange")}},
		{"a ToUnicode bfchar to a number", "<< /Subtype /TrueType /Encoding /WinAnsiEncoding /ToUnicode 6 0 R >>",
			"AB", "AB", []string{cmap("1 beginbfchar <41> 65 endbfchar")}},
		{"an unreadable ToUnicode", "<< /Subtype /TrueType /Encoding /WinAnsiEncoding /ToUnicode 6 0 R >>",
			"A\x93", "A\u201c", []string{"<< /Length 4 /Filter /LZWDecode >>\nstream\n\x80\x0b\x60\x50\nendstream"}},
		{"a malformed encoding", "<< /Subtype /Type1 /Encoding 7 0 R /ToUnicode 6 0 R >>",
			"AB", "ZB", []string{cmap("1 beginbfchar <41> <005a> endbfchar"), "<< /BaseEncoding /WinAnsiEncoding /Junk <zz> >>"}},
		{"an unknown encoding name", "<< /Subtype /Type1 /Encoding /NoSuchEncoding >>", "it's", "it\u2019s", nil},
		{"a Type1 default", "<< /Subtype /Type1 /BaseFont /Times-Roman >>", "`it's`", "\u2018it\u2019s\u2018", nil},
		{"a TrueType default", "<< /Subtype /TrueType /FontDescriptor << /Flags 0 >> >>", "\x93it's\x94", "\u201cit's\u201d", nil},
		{"a nonsymbolic TrueType default", "<< /Subtype /TrueType /FontDescriptor << /Flags 32 >> >>", "it's", "it\u2019s", nil},
		{"a symbolic TrueType with differences", "<< /Subtype /TrueType /FontDescriptor << /Flags 36 >> /Encoding << /Differences [1 /fi] >> >>",
			"\x01it's", "\ufb01it\u2019s", nil},
		{"a symbolic default", "<< /Subtype /TrueType /FontDescriptor << /Flags 4 >> >>", "it's\x93", "it's\ufb01", nil},
		{"Symbol by name", "<< /Subtype /Type1 /BaseFont /ABCDEF+Symbol >>", "it's", "it's", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := fontPage(t, "BT /F1 12 Tf <"+fmt.Sprintf("%x", tt.show)+"> Tj ET", tt.font, tt.extra...)
			if got, err := r.Page(1).GetPlainText(nil); err != nil || got != "\n"+tt.want {
				t.Errorf("GetPlainText = %q, %v; want %q", got, err, "\n"+tt.want)
			}
		})
	}
}

// TestType0ToUnicodeAnyEncoding verifies that a Type0 font with a ToUnicode
// cmap decodes through it whatever its /Encoding names.
func TestType0ToUnicodeAnyEncoding(t *testing.T) {
	cm := streamObj("1 begincodespacerange <0000> <ffff> endcodespacerange 1 beginbfchar <0001> <0041> endbfchar")
	for _, enc := range []string{"/Identity-H", "/Identity-V", "/UniJIS-UCS2-H", "/GBK-EUC-H", "7 0 R"} {
		t.Run(enc, func(t *testing.T) {
			r := fontPage(t, "BT /F1 12 Tf <00010001> Tj ET",
				"<< /Subtype /Type0 /Encoding "+enc+" /ToUnicode 6 0 R /DescendantFonts [<< /DW 500 >>] >>", cm, streamObj("embedded cmap"))
			if got, err := r.Page(1).GetPlainText(nil); err != nil || got != "\nAA" {
				t.Errorf("GetPlainText = %q, %v; want %q", got, err, "\nAA")
			}
		})
	}
}

// TestType0GBK verifies that a Type0 font with no ToUnicode cmap decodes
// codes in the GBK CMaps as GBK, one byte below a lead byte and two after,
// in each text path.
func TestType0GBK(t *testing.T) {
	for _, enc := range []string{"/GBK-EUC-H", "/GBK-EUC-V"} {
		t.Run(enc, func(t *testing.T) {
			r := fontPage(t, "BT /F1 12 Tf <61cda8d3c3> Tj ET",
				"<< /Subtype /Type0 /Encoding "+enc+" /DescendantFonts [<< /DW 500 >>] >>")
			if got, err := r.Page(1).GetPlainText(nil); err != nil || got != "\na通用" {
				t.Errorf("GetPlainText = %q, %v; want %q", got, err, "\na通用")
			}
			var got []string
			for _, tx := range r.Page(1).Content().Text {
				got = append(got, tx.S)
			}
			if want := []string{"a", "通", "用"}; !slices.Equal(got, want) {
				t.Errorf("Content = %q, want %q", got, want)
			}
		})
	}
}

// TestGBKGlyphLimit verifies that a GBK string is cut at the glyph limit by
// characters, not bytes.
func TestGBKGlyphLimit(t *testing.T) {
	raw := strings.Repeat("\xcd\xa8", 10)
	got := string(gbkEncoder{}.appendRunes(nil, raw, 7))
	if want := strings.Repeat("通", 7); got != want {
		t.Errorf("appendRunes = %q, want %q", got, want)
	}
	if got := string(gbkEncoder{}.appendRunes(nil, "a\xcd", 5)); got != "a\ufffd" {
		t.Errorf("appendRunes on a cut code = %q, want %q", got, "a\ufffd")
	}
}

// TestLigatureWidths verifies that a simple font's code whose ToUnicode
// text is several runes splits its width among them, and the codes after it
// keep their own widths.
func TestLigatureWidths(t *testing.T) {
	r := fontPage(t, "BT /F1 10 Tf (ABA) Tj ET",
		"<< /Subtype /Type1 /FirstChar 65 /LastChar 66 /Widths [600 700] /ToUnicode 6 0 R >>",
		streamObj("1 begincodespacerange <00> <ff> endcodespacerange 1 beginbfchar <41> <00660069> endbfchar"))
	type glyph struct {
		S    string
		X, W float64
	}
	var got []glyph
	for _, tx := range r.Page(1).Content().Text {
		got = append(got, glyph{tx.S, tx.X, tx.W})
	}
	want := []glyph{{"f", 0, 3}, {"i", 3, 3}, {"B", 6, 7}, {"f", 13, 3}, {"i", 16, 3}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

// TestRestoreKeepsEncoding verifies that Q restores the font codes decode
// through, with the font itself, in each text extraction path.
func TestRestoreKeepsEncoding(t *testing.T) {
	fonts := []string{
		"<< /Subtype /TrueType /Encoding /WinAnsiEncoding >>",
		"<< /Subtype /TrueType /Encoding /WinAnsiEncoding /ToUnicode 7 0 R >>",
		streamObj("1 begincodespacerange <00> <ff> endcodespacerange 1 beginbfchar <78> <0051> endbfchar"),
	}
	for _, tt := range []struct{ name, content string }{
		{"a font set before q", "BT /F1 12 Tf q /F2 12 Tf Q (x) Tj ET"},
		{"no font before q", "BT q /F2 12 Tf Q (x) Tj ET"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := openPDF(t, pagePDF("/Resources << /Font << /F1 5 0 R /F2 6 0 R >> >>", append([]string{flateObj(tt.content)}, fonts...)...))
			p := r.Page(1)
			if got := contentText(p); got != "x" {
				t.Errorf("Content shows %q, want %q", got, "x")
			}
			if got, err := p.GetPlainText(nil); err != nil || got != "\nx" {
				t.Errorf("GetPlainText = %q, %v; want %q", got, err, "\nx")
			}
			if rows, err := p.GetTextByRow(); err != nil || len(rows) != 1 || len(rows[0].Content) != 1 || rows[0].Content[0].S != "x" {
				t.Errorf("GetTextByRow = %v, %v; want x", rows, err)
			}
		})
	}
}

// TestUCS2DecodeLimit verifies that the UCS-2 encoding stops at a rune
// limit, two bytes a rune, a surrogate pair counting as one.
func TestUCS2DecodeLimit(t *testing.T) {
	raw := "\x00A\xd8\x3d\xde\x00\x00B\x00C"
	for limit, want := range []string{"", "A", "A\U0001f600", "A\U0001f600B", "A\U0001f600BC", "A\U0001f600BC"} {
		if got := decodeLimit(&ucs2Encoder{}, raw, limit); got != want {
			t.Errorf("limit %d: got %q, want %q", limit, got, want)
		}
	}
}

// TestToUnicodePasswordRefuses verifies that a ToUnicode cmap only a
// password opens refuses the page rather than fall back to the encoding.
func TestToUnicodePasswordRefuses(t *testing.T) {
	zeros := strings.Repeat("00", 32)
	data := withEncrypt(pagePDF("/Resources << /Font << /F1 5 0 R >> >>",
		streamObj("BT /F1 12 Tf (A) Tj ET"),
		"<< /Subtype /TrueType /Encoding /WinAnsiEncoding /ToUnicode 6 0 R >>",
		"<< /Length 16 /Filter /Crypt /DecodeParms << /Name /StdCF >> >>\nstream\n0123456789abcdef\nendstream",
		"<< /Filter /Standard /V 4 /R 4 /O <"+zeros+"> /U <"+zeros+"> /P -4 /StmF /Identity /StrF /Identity /CF << /StdCF << /CFM /AESV2 >> >> >>",
	), "7 0 R")
	if _, err := openPDF(t, data).Page(1).GetPlainText(nil); !errors.Is(err, ErrInvalidPassword) {
		t.Errorf("GetPlainText: err %v, want ErrInvalidPassword", err)
	}
}
