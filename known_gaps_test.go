package pdf

import (
	"bytes"
	"fmt"
	"math"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// These are behaviors the reference readers (pdf.js, poppler, and MuPDF)
// have and this library lacks. They skip unless PDF_KNOWN_GAPS is set
// (PDF_KNOWN_GAPS=1 go test -run KnownGap .); fixing one means moving its
// test beside the code it covers and dropping the skip.

// knownGap skips t, saying what the library does not do, unless
// PDF_KNOWN_GAPS is set.
func knownGap(t *testing.T, gap string) {
	t.Helper()
	if os.Getenv("PDF_KNOWN_GAPS") == "" {
		t.Skip("known gap: " + gap)
	}
}

// helvetica500 is a simple font whose printable codes are all 500 wide.
var helvetica500 = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding /FirstChar 32 /LastChar 126 /Widths [" +
	strings.TrimSpace(strings.Repeat("500 ", 95)) + "] >>"

// gapFile returns a one-page file whose /Contents is object 4, contents,
// and whose font /F1 is helvetica500, with objs as objects 6, 7, ....
func gapFile(contents string, objs ...string) []byte {
	return pagePDF("/MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >>", append([]string{contents, helvetica500}, objs...)...)
}

// wantFileText fails unless every page of data shows want, reporting a
// panic as a failure so that one gap does not end the run.
func wantFileText(t *testing.T, data []byte, want string) {
	t.Helper()
	defer func() {
		if v := recover(); v != nil {
			t.Errorf("panicked: %v; want %q", v, want)
		}
	}()
	if got := contentFileText(t, data); got != want {
		t.Errorf("text = %q, want %q", got, want)
	}
}

// A Type0 font's /Encoding CMap maps each code to the CID that /W is keyed
// by, as pdf.js, poppler, and MuPDF read it; only Identity-H is read so here,
// and every other encoding's glyphs take /DW.
func TestKnownGapType0EncodingCMapWidths(t *testing.T) {
	knownGap(t, "a Type0 font's embedded /Encoding CMap does not map codes to the CIDs /W is keyed by")
	const toUnicode = "1 begincodespacerange <0000> <ffff> endcodespacerange " +
		"2 beginbfrange <0001> <0003> <0041> <0041> <0043> <0061> endbfrange"
	for _, tc := range []struct{ name, cidRange, codes, want string }{
		{"identity", "<0000> <ffff> 0", "<000100020003>", `"A"@0.00 "B"@6.00 "C"@9.00`},
		{"offset", "<0041> <0043> 1", "<004100420043>", `"a"@0.00 "b"@6.00 "c"@9.00`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := fontPage(t, "BT /F1 12 Tf "+tc.codes+" Tj ET",
				"<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding 8 0 R /DescendantFonts [7 0 R] /ToUnicode 6 0 R >>",
				streamObj(toUnicode), cidFont("Identity", "/DW 1000 /W [1 [500 250 750]]"),
				cmapObj("1 begincodespacerange <0000> <ffff> endcodespacerange 1 begincidrange "+tc.cidRange+" endcidrange"))
			if got := glyphXs(r.Page(1)); got != tc.want {
				t.Errorf("glyphs = %s, want %s", got, tc.want)
			}
		})
	}
}

// A standard 14 font may leave out /Widths (PDF 32000 9.6.2.2); pdf.js,
// poppler, and MuPDF then advance by the font's own metrics.
func TestKnownGapStandardFontWidths(t *testing.T) {
	knownGap(t, "a standard 14 font with no /Widths does not advance by its built-in metrics")
	for _, tc := range []struct{ base, want string }{
		{"Courier", `"W"@0.00 "i"@7.20 "."@14.40`},
		{"Helvetica", `"W"@0.00 "i"@11.33 "."@13.99`},
		{"Times-Roman", `"W"@0.00 "i"@11.33 "."@14.66`},
	} {
		t.Run(tc.base, func(t *testing.T) {
			r := fontPage(t, "BT /F1 12 Tf (Wi.) Tj ET", "<< /Type /Font /Subtype /Type1 /BaseFont /"+tc.base+" /Encoding /WinAnsiEncoding >>")
			if got := glyphXs(r.Page(1)); got != tc.want {
				t.Errorf("glyphs = %s, want %s", got, tc.want)
			}
		})
	}
}

// Text under a rotated text matrix keeps its size: pdf.js and MuPDF report
// 12 here, where the first entry of the text rendering matrix alone is 0.
func TestKnownGapRotatedFontSize(t *testing.T) {
	knownGap(t, "text under a rotated text matrix does not keep its font size")
	r := fontPage(t, "BT /F1 1 Tf 0 12 -12 0 300 100 Tm (Hi) Tj ET", helvetica500)
	var got []string
	for _, tx := range r.Page(1).Content().Text {
		got = append(got, fmt.Sprintf("%s (%.0f,%.0f) size %.0f w %.0f", tx.S, tx.X, tx.Y, tx.FontSize, tx.W))
	}
	want := "H (300,100) size 12 w 6; i (300,106) size 12 w 6"
	if s := strings.Join(got, "; "); s != want {
		t.Errorf("glyphs = %s, want %s", s, want)
	}
}

// A font whose CMap writes vertically advances down the page, by the one em
// /DW2 defaults to, in pdf.js, poppler, and MuPDF.
func TestKnownGapVerticalWriting(t *testing.T) {
	knownGap(t, "a vertical CMap does not advance glyphs down the page")
	r := fontPage(t, "BT /F1 12 Tf 100 700 Td <00010002> Tj ET",
		"<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-V /DescendantFonts [7 0 R] /ToUnicode 6 0 R >>",
		streamObj("1 begincodespacerange <0000> <ffff> endcodespacerange 1 beginbfrange <0001> <0002> <3042> endbfrange"),
		cidFont("Identity", "/DW 1000"))
	text := r.Page(1).Content().Text
	if len(text) != 2 || math.Abs(text[1].X-text[0].X) > 0.01 || math.Abs(text[1].Y-(text[0].Y-12)) > 0.01 {
		t.Errorf("glyphs = %v, want the second 12 pt below the first", text)
	}
}

// A predefined CMap names the encoding of its codes, so pdf.js, poppler, and
// MuPDF read a font with no ToUnicode through it.
func TestKnownGapPredefinedCMaps(t *testing.T) {
	knownGap(t, "a Type0 font with no ToUnicode is not read through its predefined CMap")
	for _, tc := range []struct{ cmap, ordering, codes, want string }{
		{"UniJIS-UCS2-H", "Japan1", "<30423044>", "あい"},
		{"UniJIS-UTF16-V", "Japan1", "<30423044>", "あい"},
		{"UniGB-UTF16-H", "GB1", "<76ee5f55>", "目录"},
		{"90ms-RKSJ-H", "Japan1", "<93fa967b41>", "日本A"},
		{"GBKp-EUC-H", "GB1", "<ced2c3c741>", "我们A"},
	} {
		t.Run(tc.cmap, func(t *testing.T) {
			r := fontPage(t, "BT /F1 12 Tf 72 700 Td "+tc.codes+" Tj ET",
				"<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /"+tc.cmap+" /DescendantFonts ["+cidFont(tc.ordering, "/DW 1000")+"] >>")
			if got := contentText(r.Page(1)); got != tc.want {
				t.Errorf("text = %q, want %q", got, tc.want)
			}
		})
	}
}

// type1Font returns a Type1 font program whose built-in encoding holds the
// PostScript in encoding and whose glyphs, each empty and 500 wide, are
// names, with the stream entries giving its three lengths.
func type1Font(encoding string, names ...string) (program, lengths string) {
	// Both eexec and charstring encryption (Adobe Type 1 Font Format, 7).
	crypt := func(data string, r uint16) string {
		out := make([]byte, len(data))
		for i := range len(data) {
			out[i] = data[i] ^ byte(r>>8)
			r = (uint16(out[i])+r)*52845 + 22719
		}
		return string(out)
	}
	head := "%!PS-AdobeFont-1.0: Audit 001.000\n11 dict begin\n/FontName /Audit def\n/PaintType 0 def\n/FontType 1 def\n" +
		"/FontMatrix [0.001 0 0 0.001 0 0] readonly def\n/Encoding 256 array\n0 1 255 {1 index exch /.notdef put} for\n" +
		encoding + "\nreadonly def\n/FontBBox {0 0 1000 1000} readonly def\ncurrentdict end\ncurrentfile eexec\n"
	private := "dup /Private 8 dict dup begin\n/RD {string currentfile exch readstring pop} executeonly def\n/ND {noaccess def} executeonly def\n" +
		"/NP {noaccess put} executeonly def\n/BlueValues [] def\n/MinFeature {16 16} def\n/password 5839 def\n/Subrs 0 array def\n" +
		fmt.Sprintf("2 index /CharStrings %d dict dup begin\n", len(names))
	for _, name := range names {
		// 0 500 hsbw endchar, after the four bytes lenIV skips.
		private += "/" + name + " 9 RD " + crypt("\x00\x00\x00\x00\x8b\xf8\x88\x0d\x0e", 4330) + " ND\n"
	}
	private += "end\nend\nreadonly put\nnoaccess put\ndup /FontName get exch definefont pop\nmark currentfile closefile\n"
	sealed := crypt("\x00\x00\x00\x00"+private, 55665)
	tail := strings.Repeat(strings.Repeat("0", 64)+"\n", 8) + "cleartomark\n"
	return head + sealed + tail, fmt.Sprintf("/Length1 %d /Length2 %d /Length3 %d", len(head), len(sealed), len(tail))
}

// A code the font dictionary names no glyph for takes the name the embedded
// font program's own encoding gives it, in pdf.js, poppler, and MuPDF: dvips
// and old pdfTeX leave the fi and fl ligatures of Computer Modern to it.
func TestKnownGapBuiltInEncoding(t *testing.T) {
	knownGap(t, "a code the font dictionary leaves unnamed does not take the embedded Type1 program's encoding")
	program, lengths := type1Font("dup 12 /fi put\ndup 65 /A put", ".notdef", "fi", "A")
	for _, tc := range []struct{ name, encoding string }{
		{"no Encoding", ""},
		{"Differences for another code", " /Encoding << /Type /Encoding /Differences [0 /Gamma] >>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := fontPage(t, "BT /F1 12 Tf 72 700 Td <410c41> Tj ET",
				"<< /Type /Font /Subtype /Type1 /BaseFont /Audit /FirstChar 0 /LastChar 65 /Widths ["+strings.TrimSpace(strings.Repeat("500 ", 66))+"] /FontDescriptor 6 0 R"+tc.encoding+" >>",
				"<< /Type /FontDescriptor /FontName /Audit /Flags 4 /FontBBox [0 0 1000 1000] /ItalicAngle 0 /Ascent 800 /Descent -200 /CapHeight 700 /StemV 80 /FontFile 7 0 R >>",
				fmt.Sprintf("<< /Length %d %s >>\nstream\n%s\nendstream", len(program), lengths, program))
			// The ligature may stay the one code point the name fi gives.
			got := strings.ReplaceAll(contentText(r.Page(1)), "\ufb01", "fi")
			if want := "AfiA"; got != want {
				t.Errorf("text = %q, want %q", got, want)
			}
		})
	}
}

// When the cross-reference data cannot be found or read, or sends an object
// number to another object, pdf.js, poppler, and MuPDF index the objects by
// scanning the file.
func TestKnownGapRebuildsXref(t *testing.T) {
	knownGap(t, "a broken or missing cross-reference is not rebuilt by scanning the file")
	data := gapFile(streamObj(helloContent))
	startxref := regexp.MustCompile(`startxref\n\d+`)
	off, _ := strconv.Atoi(string(startxref.Find(data)[len("startxref\n"):]))
	for _, tc := range []struct{ name, startxref string }{
		{"startxref off target", fmt.Sprintf("startxref\n%d", off-12)},
		{"startxref past the end", "startxref\n99999"},
		{"no startxref", "%"},
	} {
		t.Run(tc.name, func(t *testing.T) { wantFileText(t, startxref.ReplaceAll(data, []byte(tc.startxref)), "Hello") })
	}
	t.Run("an object offset off", func(t *testing.T) {
		wantFileText(t, bytes.Replace(data, []byte("0000000009 00000 n"), []byte("0000000019 00000 n"), 1), "Hello")
	})
}

// A content stream that cannot be decoded ends the page's content there:
// pdf.js, poppler, and MuPDF keep the text shown before it.
func TestKnownGapKeepsTextBeforeBadStream(t *testing.T) {
	knownGap(t, "a content stream that fails to decode loses the text shown before it")
	t.Run("an unknown filter", func(t *testing.T) {
		wantFileText(t, gapFile("[6 0 R 7 0 R]", streamObj(helloContent), "<< /Length 4 /Filter /JBIG2Decode >>\nstream\njunk\nendstream"), "Hello")
	})
	t.Run("a truncated Flate stream", func(t *testing.T) {
		z := deflate([]byte(helloContent + "\n" + strings.Repeat("BT /F1 12 Tf 72 680 Td (and a second line, longer than the first) Tj ET\n", 3)))
		z = z[:len(z)/2]
		wantFileText(t, gapFile(fmt.Sprintf("<< /Length %d /Filter /FlateDecode >>\nstream\n%s\nendstream", len(z), z)), "Hello")
	})
}

// A stream ends at its endstream keyword when /Length is missing or does
// not lead there, in pdf.js, poppler, and MuPDF.
func TestKnownGapStreamLength(t *testing.T) {
	knownGap(t, "a stream whose /Length is missing or wrong does not end at its endstream keyword")
	for _, tc := range []struct{ name, length string }{
		{"missing", ""},
		{"short", "/Length 9"},
		{"zero", "/Length 0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantFileText(t, gapFile("<< "+tc.length+" >>\nstream\n"+helloContent+"\nendstream"), "Hello")
		})
	}
}

// ASCIIHexDecode and RunLengthDecode are standard filters (PDF 32000 7.4.2
// and 7.4.5) that pdf.js, poppler, and MuPDF decode.
func TestKnownGapStreamFilters(t *testing.T) {
	knownGap(t, "the ASCIIHexDecode and RunLengthDecode filters are not decoded")
	for _, tc := range []struct{ filter, data string }{
		// Hex digits in either case, white space among them, and the > that ends them.
		{"ASCIIHexDecode", fmt.Sprintf("%x\n%X>", helloContent[:20], helloContent[20:])},
		// A literal run, a repeated l, a literal run, and the end marker.
		{"RunLengthDecode", "\x19" + helloContent[:26] + "\xffl" + "\x07" + helloContent[28:] + "\x80"},
	} {
		t.Run(tc.filter, func(t *testing.T) {
			wantFileText(t, gapFile(fmt.Sprintf("<< /Length %d /Filter /%s >>\nstream\n%s\nendstream", len(tc.data), tc.filter, tc.data)), "Hello")
		})
	}
}

// withHeader returns data, a buildPDF file, under another header line, its
// offsets moved to match.
func withHeader(data []byte, header string) []byte {
	const old = "%PDF-1.4\n"
	shift := len(header) - len(old)
	body := regexp.MustCompile(`(?m)^\d{10} 00000 n |^startxref\n\d+`).ReplaceAllFunc(data[len(old):], func(m []byte) []byte {
		if at, ok := bytes.CutPrefix(m, []byte("startxref\n")); ok {
			off, _ := strconv.Atoi(string(at))
			return fmt.Appendf(nil, "startxref\n%d", off+shift)
		}
		off, _ := strconv.Atoi(string(m[:10]))
		return fmt.Appendf(nil, "%010d 00000 n ", off+shift)
	})
	return append([]byte(header), body...)
}

// pdf.js, poppler, and MuPDF take a header line however it ends: ImageMagick
// writes a space after the version, and other writers a NUL or half of one.
func TestKnownGapHeaderLine(t *testing.T) {
	knownGap(t, "a header line ending in a space, a NUL, or a cut-off version is refused")
	for _, header := range []string{"%PDF-1.7 \n", "%PDF-1.2\x00\n", "%PDF-1.\n"} {
		t.Run(fmt.Sprintf("%q", header), func(t *testing.T) {
			wantFileText(t, withHeader(gapFile(streamObj(helloContent)), header), "Hello")
		})
	}
}

// hybridFile returns a hybrid-reference file laid out as Word writes one: a
// table listing every object a reader before PDF 1.5 needs and marking the
// rest free, a cross-reference stream listing every object, and a last,
// empty table whose trailer names the stream in /XRefStm and the first table
// in /Prev. The font's /Encoding, which PDF 32000-1 (7.5.8.4) lets a writer
// hide as an optional entry, is hidden in an object stream, and only its
// /Differences map the codes shown to "Hello". With stale set, the first
// table lists the encoding in use too, at an older copy mapping them to
// "Ditto".
func hybridFile(stale bool) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.5\n" + pad())
	off := make([]int, 9)
	obj := func(n int, body string) {
		off[n] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", n, body)
	}
	obj(1, "<< /Type /Catalog /Pages 2 0 R >>")
	obj(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
	obj(3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>")
	obj(4, streamObj("BT /F1 12 Tf <0102030304> Tj ET"))
	obj(5, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding 6 0 R >>")
	obj(6, "<< /Type /Encoding /Differences [1 /D /i /t /o] >>")
	stale6 := off[6]
	data, first := objStmLayout([]testObj{{num: 6, body: "<< /Type /Encoding /Differences [1 /H /e /l /o] >>"}})
	obj(7, fmt.Sprintf("<< /Type /ObjStm /N 1 /First %d /Length %d >>\nstream\n%s\nendstream", first, len(data), data))
	off[8] = b.Len()
	var rows bytes.Buffer
	for i := range 9 {
		typ, f2, f3 := 1, off[i], 0
		switch i {
		case 0:
			typ, f3 = 0, 65535
		case 6:
			typ, f2 = 2, 7
		}
		rows.Write([]byte{byte(typ), byte(f2 >> 24), byte(f2 >> 16), byte(f2 >> 8), byte(f2), byte(f3 >> 8), byte(f3)})
	}
	fmt.Fprintf(&b, "8 0 obj\n<< /Type /XRef /Size 9 /W [1 4 2] /Length %d >>\nstream\n%s\nendstream\nendobj\n", rows.Len(), rows.String())
	table := b.Len()
	b.WriteString("xref\n0 9\n0000000000 65535 f \n")
	for i := 1; i <= 8; i++ {
		switch {
		case i <= 5:
			fmt.Fprintf(&b, "%010d 00000 n \n", off[i])
		case i == 6 && stale:
			fmt.Fprintf(&b, "%010d 00000 n \n", stale6)
		default:
			b.WriteString("0000000000 65535 f \n")
		}
	}
	fmt.Fprintf(&b, "trailer\n<< /Size 9 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", table)
	last := b.Len()
	fmt.Fprintf(&b, "xref\n0 0\ntrailer\n<< /Size 9 /Root 1 0 R /Prev %d /XRefStm %d >>\nstartxref\n%d\n%%%%EOF\n", table, off[8], last)
	return b.Bytes()
}

// A hybrid-reference file's /XRefStm entries resolve the objects only the
// stream lists and win over the section /Prev names (PDF 32000-1, 7.5.8.4).
func TestKnownGapHybridReferenceFile(t *testing.T) {
	knownGap(t, "a hybrid-reference file's trailer /XRefStm is ignored")
	for _, stale := range []bool{false, true} {
		t.Run(fmt.Sprintf("stale=%v", stale), func(t *testing.T) {
			r := openPDF(t, hybridFile(stale))
			var got string
			mustNotCrash(t, func() { got = contentText(r.Page(1)) })
			if got != "Hello" {
				t.Errorf("got %q, want %q", got, "Hello")
			}
		})
	}
}
