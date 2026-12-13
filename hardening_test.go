package pdf

import (
	"bytes"
	"compress/zlib"
	"encoding/ascii85"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
)

// TestSparseXrefIndexAllocation verifies that naming a far-off object number
// costs memory in proportion to the entries actually read, not to the number.
func TestSparseXrefIndexAllocation(t *testing.T) {
	data := xrefStreamPDF("/Size 1 /W [1 1 1] /Index [2147483648 1]", "\x01\x09\x00")
	if got := allocated(func() { openPDF(t, data) }); got > 8<<20 {
		t.Errorf("opening a %d-byte file allocated %d MB", len(data), got>>20)
	}
}

// TestSparseObjectNumberResolves verifies that an object numbered far past
// its neighbours, which the table keeps outside the dense slice, still
// resolves. 3000000000 is past the int range of a 32-bit build.
func TestSparseObjectNumberResolves(t *testing.T) {
	for _, id := range []int64{500000, 3000000000} {
		var b strings.Builder
		b.WriteString("%PDF-1.4\n")
		b.WriteString(pad())
		objOff := b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n<< /Type /Catalog /Pages << /Type /Pages /Kids [] /Count 3 >> >>\nendobj\n", id)
		xrefOff := b.Len()
		fmt.Fprintf(&b, "xref\n0 1\n0000000000 65535 f \n%d 1\n%010d 00000 n \n", id, objOff)
		fmt.Fprintf(&b, "trailer\n<< /Size %d /Root %d 0 R >>\n", id+1, id)
		fmt.Fprintf(&b, "startxref\n%d\n%%%%EOF\n", xrefOff)
		r := openPDF(t, []byte(b.String()))
		if got := declaredPages(r); got != 3 {
			t.Errorf("object %d: /Count = %d, want 3 (catalog not resolved)", id, got)
		}
	}
}

// TestXrefTableDenseGrowthKeepsSparse verifies that an entry stored sparse,
// because its number was far past the table at the time, is still found after
// the dense slice grows across it.
func TestXrefTableDenseGrowthKeepsSparse(t *testing.T) {
	const far = 200000
	table := newXrefTable(0)
	table.put(far, xref{ptr: objptr{far, 0}, offset: 99})
	for i := range uint32(70000) {
		table.put(i, xref{ptr: objptr{i, 0}, offset: 9})
	}
	table.put(far+1, xref{ptr: objptr{far + 1, 0}, offset: 9})
	if got := table.get(far); got.offset != 99 {
		t.Errorf("get(%d) = %+v, want the entry stored before the dense slice grew past it", far, got)
	}
}

// TestXrefDenseGrowthDoubles verifies that entries each numbered just under
// the dense slice's limit, which rises by two with every entry, do not copy
// the slice whole for each.
func TestXrefDenseGrowthDoubles(t *testing.T) {
	const n = 2000
	// Each type 1 row stores an object, and the type 3 row after it, of an
	// unknown type, stores none.
	comp := deflate(bytes.Repeat([]byte{1, 9, 3, 0}, n))
	data := xrefStreamPDF(fmt.Sprintf("/Size %d /W [1 1 0] /Index [%d %d] /Filter /FlateDecode", maxXrefPrealloc-1, maxXrefPrealloc-1, 2*n), string(comp))
	var r *Reader
	if got := allocated(func() { r = openPDF(t, data) }); got > 32<<20 {
		t.Errorf("opening a %d-byte file allocated %d MB", len(data), got>>20)
	}
	for i := range uint32(n) {
		if id := maxXrefPrealloc - 1 + 2*i; r.xref.get(id).offset != 9 {
			t.Fatalf("object %d not stored", id)
		}
	}
}

// TestResolveWithoutXref verifies that a Reader that never loaded a
// cross-reference table treats every reference as unresolvable.
func TestResolveWithoutXref(t *testing.T) {
	r := &Reader{f: bytes.NewReader(nil), end: 0}
	mustNotCrash(t, func() {
		if v := r.resolve(objptr{}, objptr{1, 0}); !v.IsNull() {
			t.Errorf("resolved %v from an empty reader", v)
		}
	})
}

// TestXrefEntryBound verifies that a table already holding maxXrefEntries
// refuses another entry on both the classic and the xref stream path.
func TestXrefEntryBound(t *testing.T) {
	full := func() *xrefTable {
		table := newXrefTable(0)
		table.n = maxXrefEntries
		return table
	}

	b := newBuffer(strings.NewReader("1 1\n0000000009 00000 n \ntrailer"), 0)
	if err := readXrefTableData(b, full()); err == nil {
		t.Error("classic table: got nil error, want the entry bound reported")
	}

	data := "\x01\x09\x00"
	r := &Reader{f: bytes.NewReader([]byte(data)), end: int64(len(data))}
	hdr := dict{name("Length"): int64(len(data)), name("W"): array{int64(1), int64(1), int64(1)}, name("Index"): array{int64(1), int64(1)}}
	if err := readXrefStreamData(r, stream{hdr, objptr{}, 0}, full(), 2); err == nil {
		t.Error("xref stream: got nil error, want the entry bound reported")
	}
}

// TestCyclicPrevChain verifies that a cross-reference /Prev pointing back at
// an already-visited offset terminates instead of re-reading the same section
// forever.
func TestCyclicPrevChain(t *testing.T) {
	headerLen := len("%PDF-1.4\n" + pad())

	t.Run("classic table", func(t *testing.T) {
		data := xrefTablePDF(
			"0 1\n0000000000 65535 f \n",
			fmt.Sprintf("<< /Size 1 /Prev %d >>", headerLen),
		)
		mustNotCrash(t, func() { openBytes(data) })
	})

	t.Run("xref stream", func(t *testing.T) {
		data := xrefStreamPDF(
			fmt.Sprintf("/Size 1 /W [1 1 1] /Prev %d", headerLen),
			"\x01\x09\x00",
		)
		mustNotCrash(t, func() { openBytes(data) })
	})

	t.Run("a stream and a table", func(t *testing.T) {
		const stream = "1 0 obj\n<< /Type /XRef /Size 1 /W [1 1 1] /Length 3 /Prev %010d >>\nstream\n\x00\x00\x00\nendstream\nendobj\n"
		table := headerLen + len(fmt.Sprintf(stream, 0))
		data := fmt.Sprintf("%%PDF-1.5\n%s"+stream+"xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size 1 /Prev %d >>\nstartxref\n%d\n%%%%EOF\n",
			pad(), table, headerLen, table)
		mustNotCrash(t, func() {
			if err := openBytes([]byte(data)); err != nil {
				t.Error(err)
			}
		})
	})
}

// TestPrevChainParsesCharged verifies that the bytes each /Prev section
// parses count against the decode budget: sections whose trailers each hold
// an open string, which swallows every later section, made opening quadratic
// in the file's size.
func TestPrevChainParsesCharged(t *testing.T) {
	const d = 3000
	const section = "xref trailer <</Size 1 /Prev %010d /S ("
	var b strings.Builder
	b.WriteString("%PDF-1.4\n")
	start, size := b.Len(), len(fmt.Sprintf(section, 0))
	for i := range d - 1 {
		fmt.Fprintf(&b, section, start+(i+1)*size)
	}
	b.WriteString("xref trailer <</Size 1 /S (")
	b.WriteString(strings.Repeat(")>>x", d))
	fmt.Fprintf(&b, "\nstartxref\n%d\n%%%%EOF\n", start)
	var le LimitError
	if err := openBytes([]byte(b.String())); !errors.As(err, &le) || le.Limit != "DecodeBudget" {
		t.Errorf("NewReader on %d nested sections: got %v, want the decode budget reported", d, err)
	}
}

// TestCyclicOutlineCombined verifies that an outline entry whose /First and
// /Next both hold the entry itself, a direct cycle seen cannot catch,
// terminates.
func TestCyclicOutlineCombined(t *testing.T) {
	d := dict{name("Title"): "t"}
	d[name("First")] = d
	d[name("Next")] = d
	r := &Reader{f: bytes.NewReader(nil), end: 0}
	r.trailer = dict{name("Root"): dict{name("Outlines"): d}}
	mustNotCrash(t, func() { r.Outline() })
}

// TestCyclicOutlineByReference verifies that an outline entry reached through
// an object reference is visited once. The node budget stops a cycle
// eventually, but a cycle of a single entry with a long title would otherwise
// be copied out tens of thousands of times.
func TestCyclicOutlineByReference(t *testing.T) {
	var b strings.Builder
	b.WriteString("%PDF-1.4\n")
	b.WriteString(pad())
	objOff := b.Len()
	b.WriteString("1 0 obj\n<< /Title (loop) /First 1 0 R /Next 1 0 R >>\nendobj\n")
	xrefOff := b.Len()
	fmt.Fprintf(&b, "xref\n0 2\n0000000000 65535 f \n%010d 00000 n \n", objOff)
	b.WriteString("trailer\n<< /Size 2 /Root << /Outlines << /First 1 0 R >> >> >>\n")
	fmt.Fprintf(&b, "startxref\n%d\n%%%%EOF\n", xrefOff)
	r := openPDF(t, []byte(b.String()))
	o := r.Outline()
	if n := countOutline(o); n != 2 || o.Child[0].Title != "loop" {
		t.Errorf("outline = %+v, want the single entry visited once", o)
	}
}

// TestOutlineAtNodeCap verifies that an outline of exactly maxOutlineNodes
// items keeps every one.
func TestOutlineAtNodeCap(t *testing.T) {
	var next object
	for range maxOutlineNodes {
		item := dict{name("Title"): "t"}
		if next != nil {
			item[name("Next")] = next
		}
		next = item
	}
	r := &Reader{}
	r.trailer = dict{name("Root"): dict{name("Outlines"): dict{name("First"): next}}}
	if got := len(r.Outline().Child); got != maxOutlineNodes {
		t.Errorf("outline has %d items, want %d", got, maxOutlineNodes)
	}
}

func countOutline(o Outline) int {
	n := 1
	for _, c := range o.Child {
		n += countOutline(c)
	}
	return n
}

// TestOutlineMalformedReturns verifies that Outline, which has no error
// return, absorbs the panic resolve raises on a broken reference rather than
// letting it reach the caller.
func TestOutlineMalformedReturns(t *testing.T) {
	r := openPDF(t, xrefTablePDF(
		"0 2\n0000000000 65535 f \n0009999999 00000 n \n",
		"<< /Size 2 /Root << /Outlines << /First 1 0 R >> >> >>",
	))
	mustNotCrash(t, func() { r.Outline() })
}

// TestObjectStreamHeaderCycle verifies that a cycle through an object
// stream's own header terminates: /N is a reference to an object the stream
// claims to contain, so following it would recurse until the stack overflowed,
// which no recover catches.
func TestObjectStreamHeaderCycle(t *testing.T) {
	data := buildObjStmPDF("/N 7 0 R /First FIRST", "", 1)
	mustNotCrash(t, func() {
		r, err := NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return
		}
		rd, err := r.GetPlainText()
		if err == nil {
			t.Error("GetPlainText: got nil error, want the cycle reported")
		}
		if rd != nil {
			t.Error("GetPlainText: got a reader with the error, want nil")
		}
	})
}

// TestOddLengthHexString verifies the PDF 7.3.4.3 rule: a hex string with an
// odd digit count behaves as if a final 0 were appended.
func TestOddLengthHexString(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"<F>", "\xf0"},
		{"<ABC>", "\xab\xc0"},
		{"<901FA>", "\x90\x1f\xa0"},
		{"<90 1F A>", "\x90\x1f\xa0"},
	} {
		var tok token
		mustNotCrash(t, func() {
			b := newBuffer(strings.NewReader(tc.in), 0)
			b.allowEOF = true
			tok = b.readToken()
		})
		if got, ok := tok.(string); !ok || got != tc.want {
			t.Errorf("%q: token = %#v, want %q", tc.in, tok, tc.want)
		}
	}
}

// TestXrefStreamZeroWidths verifies that an xref stream whose /W widths sum
// to zero, so that its entries consume no input, is rejected.
func TestXrefStreamZeroWidths(t *testing.T) {
	data := xrefStreamPDF("/Size 8388608 /W [0 0 0]", "")
	var err error
	got := allocated(func() { err = openBytes(data) })
	if err == nil {
		t.Error("NewReader: got nil error, want the zero-width /W rejected")
	}
	if got > 8<<20 {
		t.Errorf("opening a %d-byte file allocated %d MB", len(data), got>>20)
	}
}

// TestCmapCountMismatchSalvaged verifies that a block whose declared count
// exceeds the pairs present keeps the pairs that are there. Generators
// miscount these blocks often enough that discarding the whole cmap turns
// readable text into raw codes.
func TestCmapCountMismatchSalvaged(t *testing.T) {
	const space = "1 begincodespacerange <00> <ff> endcodespacerange "

	tests := []struct {
		name    string
		content string
		in, out string
	}{
		{"bfchar over", space + "3 beginbfchar <41> <0061> <42> <0062> endbfchar", "A", "a"},
		{"bfrange over", space + "2 beginbfrange <43> <45> <0063> endbfrange", "D", "d"},
		{"codespace over", "2 begincodespacerange <00> <ff> endcodespacerange 1 beginbfchar <41> <0061> endbfchar", "A", "a"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := readCmap(rawStream(tt.content))
			if m == nil {
				t.Fatal("readCmap returned nil, want the salvaged mappings")
			}
			if got := m.Decode(tt.in); got != tt.out {
				t.Errorf("Decode(%q) = %q, want %q", tt.in, got, tt.out)
			}
		})
	}
}

// TestCmapMissingBeginDiscarded verifies that a block closed without ever
// being opened discards the cmap: with no codespace ranges at all a cmap maps
// every byte to the replacement character, so falling back to raw bytes reads
// better.
func TestCmapMissingBeginDiscarded(t *testing.T) {
	for _, content := range []string{
		"endcodespacerange 1 beginbfchar <41> <0061> endbfchar",
		"1 begincodespacerange <00> <ff> endcodespacerange endbfchar",
		"1 begincodespacerange <00> <ff> endcodespacerange endbfrange",
	} {
		if m := readCmap(rawStream(content)); m != nil {
			t.Errorf("readCmap(%q) = %v, want nil", content, m)
		}
	}
}

// TestToUnicodeStreamErrorReported verifies that a Type0 font's ToUnicode
// stream that cannot be read at all -- an unsupported filter here -- is
// reported like any other unreadable stream, rather than silently decoding
// text with no cmap, since the font has no other map to Unicode.
func TestToUnicodeStreamErrorReported(t *testing.T) {
	const content = "BT /F1 12 Tf (AB) Tj ET"
	file := content + "junk"
	r := &Reader{f: bytes.NewReader([]byte(file)), end: int64(len(file))}
	toUnicode := stream{dict{name("Length"): int64(4), name("Filter"): name("LZWDecode")}, objptr{}, int64(len(content))}
	font := dict{name("Type"): name("Font"), name("Subtype"): name("Type0"), name("ToUnicode"): toUnicode}
	page := dict{
		name("Resources"): dict{name("Font"): dict{name("F1"): font}},
		name("Contents"):  stream{dict{name("Length"): int64(len(content))}, objptr{}, 0},
	}
	p := Page{V: Value{r: r, data: page}}
	if _, err := p.GetPlainText(nil); err == nil {
		t.Error("GetPlainText: got nil error, want the unsupported ToUnicode filter reported")
	}
}

// TestDeepPageTreeInheritsResources verifies that a page as deep as the page
// tree walk allows still inherits attributes from the top of the tree: Page
// descends maxPageTreeDepth levels, so the page has that many ancestors.
func TestDeepPageTreeInheritsResources(t *testing.T) {
	root := dict{name("Resources"): dict{name("Font"): dict{name("F1"): dict{}}}}
	cur := root
	for i := 0; i < maxPageTreeDepth-1; i++ {
		cur = dict{name("Parent"): cur}
	}
	page := dict{name("Type"): name("Page"), name("Parent"): cur}
	r := &Reader{f: bytes.NewReader(nil), end: 0}
	p := Page{V: Value{r: r, data: page}}
	if got := p.Fonts(); len(got) != 1 || got[0] != "F1" {
		t.Errorf("Fonts = %v, want [F1]", got)
	}
}

// TestNegativeStreamLength verifies that a negative /Length yields an empty
// stream rather than one running to the end of the file.
func TestNegativeStreamLength(t *testing.T) {
	const file = "stream body and everything after it"
	r := &Reader{f: bytes.NewReader([]byte(file)), end: int64(len(file))}
	v := Value{r: r, data: stream{dict{name("Length"): int64(-1)}, objptr{}, 0}}
	got, err := io.ReadAll(v.Reader())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("read %d bytes from a stream with /Length -1, want 0", len(got))
	}
}

// TestObjectStreamIndexJunk verifies that junk in an object stream's index
// table is skipped rather than ending the scan, so the objects listed after it
// still resolve: a non-integer offset, a negative one in a pair not looked up,
// and object numbers outside the 32-bit range, which must not alias real ones.
func TestObjectStreamIndexJunk(t *testing.T) {
	for _, prefix := range []string{"9 12.0 ", "9 -1 ", "4294967297 5 ", "-4294967295 5 "} {
		t.Run(strings.TrimSpace(prefix), func(t *testing.T) {
			text, err := openPDF(t, buildObjStmPDF("/N 4 /First FIRST", prefix, 0)).GetPlainText()
			if err != nil {
				t.Fatalf("GetPlainText: %v", err)
			}
			if got, _ := io.ReadAll(text); !strings.Contains(string(got), "Hello Stream") {
				t.Errorf("GetPlainText = %q, want it to contain %q", got, "Hello Stream")
			}
		})
	}
}

// noRuntimePanic fails if fn panics with a runtime error. Page and NumPage
// report malformed input by panicking, so other panics are expected.
func noRuntimePanic(t *testing.T, fn func()) {
	t.Helper()
	p, timedOut := run(t, fn)
	if timedOut {
		t.Errorf("did not return within %v", caseTimeout)
	}
	if _, ok := p.(runtime.Error); ok {
		t.Errorf("runtime panic: %v", p)
	}
}

// TestNegativeOffsets verifies that negative or backward offsets in the xref
// table or in an object stream are reported as malformed input rather than
// indexing a buffer out of range.
func TestNegativeOffsets(t *testing.T) {
	negXref := buildPDF(
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [] /Count 0 >>",
	)
	i := bytes.Index(negXref, []byte(" 65535 f \n")) + len(" 65535 f \n")
	copy(negXref[i:], "-000000001")

	tests := []struct {
		name string
		data []byte
	}{
		{"xref offset", negXref},
		{"xref stream offset", xrefStreamPDF("/Size 2 /W [1 8 0] /Index [1 1] /Root 1 0 R", "\x01"+strings.Repeat("\xff", 8))},
		{"object stream First", objStmPDFWith("/N 3 /First -100000")},
		{"object stream seek back", buildObjStmPDF("/N 1103 /First 1", strings.Repeat("9 0 ", 1100), 0)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := NewReader(bytes.NewReader(tt.data), int64(len(tt.data)))
			if err != nil {
				return
			}
			noRuntimePanic(t, func() { r.NumPage() })
			noRuntimePanic(t, func() { r.Page(1) })
		})
	}
}

// TestNegativeXrefStart verifies that a negative startxref or /Prev is
// reported as malformed input rather than slicing the lexer's buffer out of
// range.
func TestNegativeXrefValues(t *testing.T) {
	for name, data := range map[string][]byte{
		"startxref":        []byte("%PDF-1.4\n" + pad() + "startxref\n-1\n%%EOF\n"),
		"table Prev":       xrefTablePDF("0 1\n0000000000 65535 f \n", "<< /Size 1 /Prev -1 >>"),
		"stream Prev":      xrefStreamPDF("/Size 1 /W [1 1 1] /Prev -1", "\x00\x00\x00"),
		"table Size":       xrefTablePDF("0 1\n0000000000 65535 f \n", "<< /Size -1 >>"),
		"table count":      xrefTablePDF("0 1\n0000000000 65535 f \n1 -1\n", "<< /Size 2 >>"),
		"stream count":     xrefStreamPDF("/Size 4 /W [1 1 1] /Index [1 -1 2 1]", "\x01\x09\x00"),
		"prev stream Size": prevXrefStreamPDF("/Size -1 /Index [0 1]"),
	} {
		if err := openBytes(data); err == nil || strings.Contains(err.Error(), "runtime error") {
			t.Errorf("%s: got %v, want it reported as malformed", name, err)
		}
	}
}

// prevXrefStreamPDF builds a PDF whose xref stream's /Prev is a second
// xref stream carrying hdr, each holding one free row.
func prevXrefStreamPDF(hdr string) []byte {
	section := func(num int, hdr string) string {
		return fmt.Sprintf("%d 0 obj\n<< /Type /XRef /W [1 1 1] /Length 3 %s >>\nstream\n\x00\x00\x00\nendstream\nendobj\n", num, hdr)
	}
	var b strings.Builder
	b.WriteString("%PDF-1.5\n")
	b.WriteString(pad())
	prev := b.Len()
	b.WriteString(section(1, hdr))
	start := b.Len()
	b.WriteString(section(2, fmt.Sprintf("/Size 1 /Prev %d", prev)))
	fmt.Fprintf(&b, "startxref\n%d\n%%%%EOF\n", start)
	return []byte(b.String())
}

// TestReadsStopAtDeclaredEnd verifies that no offset or /Length reaches past
// the size given to NewReader into the rest of its ReaderAt.
func TestReadsStopAtDeclaredEnd(t *testing.T) {
	const beyond = "SECRET"
	// open reads data, declared as its own length, followed by tail.
	open := func(data []byte, tail string) (*Reader, error) {
		all := append(slices.Clip(data), tail...)
		return NewReader(bytes.NewReader(all), int64(len(data)))
	}
	// pastEnd is an offset into the tail of a file data long.
	pastEnd := func(data []byte) int { return len(data) + 10 }
	xrefAt := "xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size 1 /Root << /" + beyond + " true >> >>\n"

	t.Run("startxref", func(t *testing.T) {
		data := []byte("%PDF-1.4\n" + pad() + "startxref\n0000000000\n%%EOF\n")
		data = bytes.Replace(data, []byte("0000000000"), fmt.Appendf(nil, "%010d", pastEnd(data)), 1)
		if _, err := open(data, strings.Repeat(" ", 10)+xrefAt); err == nil || !strings.Contains(err.Error(), "outside") {
			t.Errorf("got %v, want startxref reported outside the file", err)
		}
	})

	t.Run("Prev", func(t *testing.T) {
		data := xrefTablePDF("0 1\n0000000000 65535 f \n", "<< /Size 1 /Prev 0000000000 >>")
		data = bytes.Replace(data, []byte("/Prev 0000000000"), fmt.Appendf(nil, "/Prev %010d", pastEnd(data)), 1)
		if _, err := open(data, strings.Repeat(" ", 10)+xrefAt); err == nil || !strings.Contains(err.Error(), "outside") {
			t.Errorf("got %v, want /Prev reported outside the file", err)
		}
	})

	t.Run("object offset", func(t *testing.T) {
		data := xrefTablePDF("0 2\n0000000000 65535 f \n0000000000 00000 n \n", "<< /Size 2 /Root 1 0 R >>")
		data = bytes.Replace(data, []byte("0000000000 00000 n"), fmt.Appendf(nil, "%010d 00000 n", pastEnd(data)), 1)
		r, err := open(data, strings.Repeat(" ", 10)+"1 0 obj\n<< /"+beyond+" true >>\nendobj\n")
		if err != nil {
			t.Fatal(err)
		}
		var root Value
		mustNotCrash(t, func() {
			defer func() { recover() }()
			root = r.Trailer().Key("Root")
		})
		if root.Key(beyond).Bool() {
			t.Errorf("resolved object 1 from past the declared end")
		}
	})

	t.Run("stream Length", func(t *testing.T) {
		data := pagePDF("", "<< /Length 100000 >>\nstream\nBT (in) Tj ET\nendstream")
		r, err := open(data, beyond)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(r.Page(1).V.Key("Contents").Reader())
		if !bytes.Contains(got, []byte("(in)")) || bytes.Contains(got, []byte(beyond)) {
			t.Errorf("stream read %q, want it cut at the declared end", got)
		}
	})
}

// buildPDF returns a file holding objs as objects 1, 2, ..., with object 1
// as the catalog.
func buildPDF(objs ...string) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.4\n")
	offs := make([]int, len(objs))
	for i, o := range objs {
		offs[i] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, o)
	}
	xref := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for _, off := range offs {
		fmt.Fprintf(&b, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xref)
	return b.Bytes()
}

// pagePDF returns a file of one page, object 3, holding the entries page and
// /Contents 4 0 R, with objs as objects 4, 5, ....
func pagePDF(page string, objs ...string) []byte {
	return buildPDF(append([]string{
		"<< /Type /Catalog /Pages 2 0 R >>",
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /Contents 4 0 R " + page + " >>",
	}, objs...)...)
}

func deflate(data []byte) []byte {
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	w.Write(data)
	w.Close()
	return b.Bytes()
}

// flateObj returns a Flate-compressed stream object holding content.
func flateObj(content string) string {
	z := deflate([]byte(content))
	return fmt.Sprintf("<< /Length %d /Filter /FlateDecode >>\nstream\n%s\nendstream", len(z), z)
}

// TestXrefTableAtEntryCap verifies that a compressed xref stream describing
// more entries than the table may hold, eight million from 24 KB, is refused
// within a modest allocation.
func TestXrefTableAtEntryCap(t *testing.T) {
	const rows = 1 << 23
	comp := deflate(bytes.Repeat([]byte{1, 9, 0}, rows))
	data := xrefStreamPDF(fmt.Sprintf("/Size %d /W [1 1 1] /Filter /FlateDecode", rows), string(comp))
	var err error
	got := allocated(func() { err = openBytes(data) })
	if err == nil {
		t.Errorf("NewReader: got nil error, want the entry bound reported")
	}
	if got > 128<<20 {
		t.Errorf("opening a %d-byte file allocated %d MB", len(data), got>>20)
	}
}

// TestXrefRowsBounded verifies that the rows an xref stream chain is scanned
// for count against one budget, of exactly maxXrefRows, whether or not they
// are stored: rows of an unknown type, or for objects a later section already
// describes, included.
func TestXrefRowsBounded(t *testing.T) {
	chain := func(rows int) []byte {
		comp := deflate(bytes.Repeat([]byte{3, 0}, rows))
		section := func(num int, extra string) string {
			return fmt.Sprintf("%d 0 obj\n<< /Type /XRef /Size %d /W [1 1 0] /Filter /FlateDecode /Length %d %s >>\nstream\n%s\nendstream\nendobj\n",
				num, rows, len(comp), extra, comp)
		}

		var b strings.Builder
		b.WriteString("%PDF-1.5\n")
		b.WriteString(pad())
		prev := b.Len()
		b.WriteString(section(1, ""))
		start := b.Len()
		b.WriteString(section(2, fmt.Sprintf("/Prev %d", prev)))
		fmt.Fprintf(&b, "startxref\n%d\n%%%%EOF\n", start)
		return []byte(b.String())
	}

	if err := openBytes(chain(maxXrefRows / 2)); err != nil {
		t.Errorf("%d rows: NewReader: %v", maxXrefRows, err)
	}
	if err := openBytes(chain(maxXrefRows/2 + 1)); err == nil || !strings.Contains(err.Error(), "rows") {
		t.Errorf("%d rows: got %v, want the row budget reported", maxXrefRows+2, err)
	}

	// A table under a stream draws on the same budget.
	mixed := func(streamRows int) []byte {
		comp := deflate(bytes.Repeat([]byte{3, 0}, streamRows))
		data := xrefTablePDF("0 2\n0000000000 65535 f \n0000000000 65535 f \n", "<< /Size 2 >>")
		table := bytes.Index(data, []byte("xref"))
		start := len(data)
		data = fmt.Appendf(data, "1 0 obj\n<< /Type /XRef /Size %d /W [1 1 0] /Filter /FlateDecode /Prev %d /Length %d >>\nstream\n%s\nendstream\nendobj\n",
			streamRows, table, len(comp), comp)
		return fmt.Appendf(data, "startxref\n%d\n%%%%EOF\n", start)
	}
	if err := openBytes(mixed(maxXrefRows - 2)); err != nil {
		t.Errorf("%d rows over a table of 2: NewReader: %v", maxXrefRows-2, err)
	}
	if err := openBytes(mixed(maxXrefRows - 1)); err == nil || !strings.Contains(err.Error(), "rows") {
		t.Errorf("%d rows over a table of 2: got %v, want the row budget reported", maxXrefRows-1, err)
	}
}

// TestObjectStreamByteCap verifies that an object stream may decode to
// exactly maxObjStmBytes, and that resolving an object placed further in is
// refused rather than inflating the whole gap, which nested Flate makes
// gigabytes from kilobytes.
func TestObjectStreamByteCap(t *testing.T) {
	const catalog = "<< /Type /Catalog /Pages << /Type /Pages /Kids [] /Count 7 >> >>"
	// open returns a file whose object stream decodes to size bytes, the
	// catalog last.
	open := func(size int) *Reader {
		gap := size - len(catalog) - len(fmt.Sprintf("1 %d ", size))
		index := fmt.Sprintf("1 %d ", gap)
		comp := deflate([]byte(index + strings.Repeat("\x00", gap) + catalog))

		var b strings.Builder
		b.WriteString("%PDF-1.5\n")
		off := b.Len()
		fmt.Fprintf(&b, "2 0 obj\n<< /Type /ObjStm /N 1 /First %d /Filter /FlateDecode /Length %d >>\nstream\n%s\nendstream\nendobj\n",
			len(index), len(comp), comp)
		xref := b.Len()
		rows := []byte{0, 0, 0, 0, 0, 2, 0, 0, 2, 0}
		rows = append(rows, 1, byte(off>>16), byte(off>>8), byte(off), 0)
		rows = append(rows, 1, byte(xref>>16), byte(xref>>8), byte(xref), 0)
		fmt.Fprintf(&b, "3 0 obj\n<< /Type /XRef /Size 4 /W [1 3 1] /Root 1 0 R /Length %d >>\nstream\n%s\nendstream\nendobj\n", len(rows), rows)
		fmt.Fprintf(&b, "startxref\n%d\n%%%%EOF\n", xref)
		return openPDF(t, []byte(b.String()))
	}

	r := open(maxObjStmBytes)
	if p, _ := run(t, func() {
		if got := declaredPages(r); got != 7 {
			t.Errorf("/Count = %d, want 7", got)
		}
	}); p != nil {
		t.Errorf("%d bytes: resolving the catalog panicked: %v", maxObjStmBytes, p)
	}
	r = open(maxObjStmBytes + 1)
	p, _ := run(t, func() { r.NumPage() })
	if p == nil || !strings.Contains(fmt.Sprint(p), "exceeds") {
		t.Errorf("%d bytes: NumPage: got panic %v, want the object stream size cap reported", maxObjStmBytes+1, p)
	}
}

// A testObj is an object for xrefStreamFile: a body, or the members of an
// object stream whose header is hdr with FIRST and NUM filled in, or with in
// set, an entry alone placing the object in object stream in.
type testObj struct {
	num     int
	body    string
	hdr     string
	members []testObj
	in      int
}

// objStmLayout returns the decoded data of an object stream holding members
// and its /First.
func objStmLayout(members []testObj) (string, int) {
	var index, bodies strings.Builder
	for _, m := range members {
		fmt.Fprintf(&index, "%d %d ", m.num, bodies.Len())
		bodies.WriteString(m.body + "\n")
	}
	return index.String() + bodies.String(), index.Len()
}

// xrefStreamFile returns a file holding objs behind an xref stream, with
// object 1 as the catalog. An object stream's data is Flate-compressed
// unless its hdr names a filter.
func xrefStreamFile(objs ...testObj) []byte {
	var b bytes.Buffer
	b.WriteString("%PDF-1.5\n")
	rows := map[int][3]int{0: {0, 0, 65535}}
	size := 0
	for _, o := range objs {
		size = max(size, o.num+1)
		if o.in != 0 {
			rows[o.num] = [3]int{2, o.in, 0}
			continue
		}
		rows[o.num] = [3]int{1, b.Len(), 0}
		if o.members == nil {
			fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", o.num, o.body)
			continue
		}
		data, first := objStmLayout(o.members)
		for i, m := range o.members {
			rows[m.num] = [3]int{2, o.num, i}
			size = max(size, m.num+1)
		}
		hdr := strings.NewReplacer("FIRST", fmt.Sprint(first), "NUM", fmt.Sprint(len(o.members))).Replace(o.hdr)
		// An hdr naming its own filter keeps the data as it is.
		z := []byte(data)
		if !strings.Contains(hdr, "/Filter") {
			z, hdr = deflate(z), hdr+" /Filter /FlateDecode"
		}
		fmt.Fprintf(&b, "%d 0 obj\n<< /Type /ObjStm %s /Length %d >>\nstream\n%s\nendstream\nendobj\n", o.num, hdr, len(z), z)
	}
	rows[size] = [3]int{1, b.Len(), 0}
	var e bytes.Buffer
	for i := range size + 1 {
		r := rows[i]
		e.Write([]byte{byte(r[0]), byte(r[1] >> 24), byte(r[1] >> 16), byte(r[1] >> 8), byte(r[1]), byte(r[2] >> 8), byte(r[2])})
	}
	xref := b.Len()
	fmt.Fprintf(&b, "%d 0 obj\n<< /Type /XRef /Size %d /W [1 4 2] /Root 1 0 R /Length %d >>\nstream\n%s\nendstream\nendobj\n", size, size+1, e.Len(), e.String())
	fmt.Fprintf(&b, "startxref\n%d\n%%%%EOF\n", xref)
	return b.Bytes()
}

// TestObjectStreamHeaderFanout verifies that an object stream's header is
// read without following references into other object streams. Each stream
// here takes /N and /First from the next, so following them would double the
// decoding at every level.
func TestObjectStreamHeaderFanout(t *testing.T) {
	const depth = 16
	levels := make([][]testObj, depth+1)
	levels[0] = []testObj{{num: 1, body: "<< /Type /Catalog /Pages << /Type /Pages /Kids [] /Count 7 >> >>"}}
	for i := 1; i <= depth; i++ {
		_, first := objStmLayout(levels[i-1])
		levels[i] = []testObj{
			{num: 200 + 2*i, body: fmt.Sprint(len(levels[i-1]))},
			{num: 201 + 2*i, body: fmt.Sprint(first)},
		}
	}
	var objs []testObj
	for i, members := range levels {
		hdr := "/N NUM /First FIRST"
		if i < depth {
			hdr = fmt.Sprintf("/N %d 0 R /First %d 0 R", 202+2*i, 203+2*i)
		}
		objs = append(objs, testObj{num: 100 + i, hdr: hdr, members: members})
	}
	data := xrefStreamFile(objs...)
	r := openPDF(t, data)
	if got := allocated(func() { run(t, func() { r.NumPage() }) }); got > 8<<20 {
		t.Errorf("NumPage on a %d-byte file allocated %d MB", len(data), got>>20)
	}
}

// TestObjectStreamIndexCap verifies that object streams may index exactly
// maxXrefEntries objects between them, and not one more.
func TestObjectStreamIndexCap(t *testing.T) {
	data := xrefStreamFile(testObj{num: 2, hdr: "/N NUM /First FIRST", members: []testObj{
		{num: 3, body: "null"},
		{num: 1, body: "<< /Type /Catalog /Pages << /Type /Pages /Kids [] /Count 7 >> >>"},
	}})
	for _, tt := range []struct {
		before int64
		ok     bool
	}{{maxXrefEntries - 2, true}, {maxXrefEntries - 1, false}} {
		r := openPDF(t, data)
		r.cache.indexed.Store(tt.before)
		got := 0
		p, _ := run(t, func() { got = declaredPages(r) })
		if tt.ok && (p != nil || got != 7) {
			t.Errorf("%d indexed before: /Count = %d, panic %v; want 7", tt.before, got, p)
		}
		if !tt.ok && !strings.Contains(fmt.Sprint(p), "index more than") {
			t.Errorf("%d indexed before: got panic %v, want the index cap reported", tt.before, p)
		}
	}
}

// TestObjectStreamExtendsCap verifies that an object found maxObjStmExtends
// streams down an /Extends chain resolves, and one a stream further does not.
func TestObjectStreamExtendsCap(t *testing.T) {
	const catalog = "<< /Type /Catalog /Pages << /Type /Pages /Kids [] /Count 7 >> >>"
	for _, n := range []int{maxObjStmExtends, maxObjStmExtends + 1} {
		var objs []testObj
		for i := range n {
			hdr, member := "/N NUM /First FIRST", testObj{num: 1, body: catalog}
			if i < n-1 {
				hdr += fmt.Sprintf(" /Extends %d 0 R", 101+i)
				member = testObj{num: 200 + i, body: "null"}
			}
			objs = append(objs, testObj{num: 100 + i, hdr: hdr, members: []testObj{member}})
		}
		r := openPDF(t, xrefStreamFile(append(objs, testObj{num: 1, in: 100})...))
		got := 0
		p, _ := run(t, func() { got = declaredPages(r) })
		if n == maxObjStmExtends && (p != nil || got != 7) {
			t.Errorf("chain of %d: /Count = %d, panic %v; want 7", n, got, p)
		}
		if n > maxObjStmExtends && !strings.Contains(fmt.Sprint(p), "too long") {
			t.Errorf("chain of %d: got panic %v, want the chain cap reported", n, p)
		}
	}
}

// TestObjectStreamDecodedOnce verifies that resolving many objects from one
// object stream decodes it once, not once per object.
func TestObjectStreamDecodedOnce(t *testing.T) {
	const pages = 1000
	members := []testObj{
		{num: 3, body: "(" + strings.Repeat("x", 1<<20) + ")"},
		{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
	}
	var kids strings.Builder
	for i := range pages {
		fmt.Fprintf(&kids, "%d 0 R ", 10+i)
		members = append(members, testObj{num: 10 + i, body: "<< /Type /Page /Parent 2 0 R >>"})
	}
	members = append(members, testObj{num: 2, body: fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", kids.String(), pages)})
	r := openPDF(t, xrefStreamFile(testObj{num: 5, hdr: "/N NUM /First FIRST", members: members}))
	got := allocated(func() {
		kids := r.Trailer().Key("Root").Key("Pages").Key("Kids")
		for i := range kids.Len() {
			if got := kids.Index(i).Key("Type").Name(); got != "Page" {
				t.Fatalf("kid %d has /Type %q, want Page", i, got)
			}
		}
	})
	if got > 16<<20 {
		t.Errorf("resolving %d objects from one stream allocated %d MB", pages, got>>20)
	}
}

// TestFilterChainCap verifies that a /Filter array of up to maxFilters
// decodes and a longer one is refused before its decoders are built.
func TestFilterChainCap(t *testing.T) {
	page := func(layers int) Page {
		content := "BT (x) Tj ET"
		for range layers {
			var b bytes.Buffer
			w := ascii85.NewEncoder(&b)
			w.Write([]byte(content))
			w.Close()
			content = b.String() + "~>"
		}
		return openPDF(t, pagePDF("",
			fmt.Sprintf("<< /Length %d /Filter 5 0 R >>\nstream\n%s\nendstream", len(content), content),
			"["+strings.Repeat("/ASCII85Decode ", layers)+"]",
		)).Page(1)
	}
	if got, err := page(maxFilters).GetPlainText(nil); err != nil || got != "\nx" {
		t.Errorf("%d filters: GetPlainText = %q, %v; want %q", maxFilters, got, err, "\nx")
	}
	if _, err := page(maxFilters + 1).GetPlainText(nil); err == nil || !strings.Contains(err.Error(), "filters") {
		t.Errorf("%d filters: got %v, want the filter cap reported", maxFilters+1, err)
	}
}

// TestDecodeBudgetBeneathPredictor verifies that the inflate beneath a
// predictor counts against the budget.
func TestDecodeBudgetBeneathPredictor(t *testing.T) {
	var z bytes.Buffer
	zw := zlib.NewWriter(&z)
	row := bytes.Repeat([]byte{2}, 1<<20)
	for range minDecodeBudget>>20 + 1 {
		zw.Write(row)
	}
	zw.Close()
	r := openPDF(t, pagePDF("",
		fmt.Sprintf("<< /Length %d /Filter /FlateDecode /DecodeParms << /Predictor 12 >> >>\nstream\n%s\nendstream", z.Len(), z.String()),
	))
	// Read the stream directly: its rows yield bytes, which would meet
	// Interpret's content cap first.
	if _, err := io.Copy(io.Discard, r.Page(1).V.Key("Contents").Reader()); err == nil || !strings.Contains(err.Error(), "budget") {
		t.Errorf("reading the stream: got %v, want the decode budget reported", err)
	}
}

// TestDecodeBudget verifies that the bytes all of a Reader's streams decode
// to count against one budget, however many pages share one stream.
func TestDecodeBudget(t *testing.T) {
	const chunk = 8 << 20
	pages := minDecodeBudget/chunk + 1
	objs := []string{"<< /Type /Catalog /Pages 2 0 R >>", "", flateObj(strings.Repeat("\x00", chunk) + "BT (x) Tj ET")}
	var kids strings.Builder
	for i := range pages {
		fmt.Fprintf(&kids, "%d 0 R ", 4+i)
		objs = append(objs, "<< /Type /Page /Parent 2 0 R /Contents 3 0 R >>")
	}
	objs[1] = fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", kids.String(), pages)
	r := openPDF(t, buildPDF(objs...))
	var err error
	for i := 1; i <= pages; i++ {
		if _, err = r.Page(i).GetPlainText(nil); err != nil {
			break
		}
	}
	if err == nil || !strings.Contains(err.Error(), "budget") {
		t.Errorf("reading %d pages of %d MB each: got %v, want the decode budget reported", pages, chunk>>20, err)
	}
}

// TestDecodeBudgetCountsObjects verifies that the bytes of an object parsed
// from the file count against the decode budget too, since pages sharing one
// large /Resources dict parse it for each page.
func TestDecodeBudgetCountsObjects(t *testing.T) {
	const size = 1 << 20
	pages := minDecodeBudget/size + 1
	content := "BT /F1 12 Tf (a) Tj ET"
	objs := []string{"<< /Type /Catalog /Pages 2 0 R >>", "",
		"<< /Font << /F1 4 0 R >> /Junk (" + strings.Repeat("x", size) + ") >>",
		"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
		fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content)}
	var kids strings.Builder
	for i := range pages {
		fmt.Fprintf(&kids, "%d 0 R ", 6+i)
		objs = append(objs, "<< /Type /Page /Parent 2 0 R /Contents 5 0 R /Resources 3 0 R >>")
	}
	objs[1] = fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", kids.String(), pages)
	r := openPDF(t, buildPDF(objs...))
	if _, err := r.GetPlainText(); err == nil || !strings.Contains(err.Error(), "budget") {
		t.Errorf("%d pages sharing a %d MB dict: got %v, want the decode budget reported", pages, size>>20, err)
	}
}

// streamObj returns a stream object holding content.
func streamObj(content string) string {
	return fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content)
}

// TestFontLookupOncePerPage verifies that a page resolves its /Font
// dictionary once, not on every Tf.
func TestFontLookupOncePerPage(t *testing.T) {
	p := openPDF(t, pagePDF("/Resources 5 0 R",
		streamObj(strings.Repeat("/F1 1 Tf /F2 1 Tf ", 20000)),
		"<< /Font << /F1 6 0 R >> >>",
		"null",
	)).Page(1)
	if got := allocated(func() { p.Content() }); got > 16<<20 {
		t.Errorf("Content allocated %d MB", got>>20)
	}
}

// TestNullFontEntryDecodes verifies that a font entry naming a missing
// object still decodes through PDFDocEncoding rather than passing raw bytes
// through.
func TestNullFontEntryDecodes(t *testing.T) {
	r := openPDF(t, pagePDF("/Resources << /Font << /F1 99 0 R >> >>", streamObj("BT /F1 12 Tf (\x80) Tj ET")))
	if got, err := r.Page(1).GetPlainText(nil); err != nil || got != "\n\u2022" {
		t.Errorf("GetPlainText = %q, %v; want %q", got, err, "\n\u2022")
	}
}

// TestFontSharedByNames verifies that names referring to one font object
// share one parse of it, on a page and across a document.
func TestFontSharedByNames(t *testing.T) {
	const names = 64
	var fonts, content strings.Builder
	content.WriteString("BT ")
	for i := range names {
		fmt.Fprintf(&fonts, "/F%d 5 0 R ", i)
		fmt.Fprintf(&content, "/F%d 12 Tf (x) Tj ", i)
	}
	content.WriteString("ET")
	font := "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Junk [" + strings.Repeat("0 ", 250000) + "] >>"
	r := openPDF(t, xrefStreamFile(
		testObj{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
		testObj{num: 2, body: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		testObj{num: 3, body: "<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << " + fonts.String() + ">> >> >>"},
		testObj{num: 4, body: streamObj(content.String())},
		testObj{num: 6, hdr: "/N NUM /First FIRST", members: []testObj{{num: 5, body: font}}},
	))
	if got := allocated(func() { r.Page(1).Content() }); got > 64<<20 {
		t.Errorf("Content allocated %d MB", got>>20)
	}
	if got := allocated(func() { r.GetPlainText() }); got > 64<<20 {
		t.Errorf("GetPlainText allocated %d MB", got>>20)
	}
}

// TestFontsResolvedOnUse verifies that Page.Content resolves only the fonts
// its text operators select, so that a page inheriting fat resources or naming
// thousands of fonts pays for those alone, and remembers no name the page does
// not define.
func TestFontsResolvedOnUse(t *testing.T) {
	junk := "/Junk [" + strings.Repeat("0 ", 250000) + "]"
	t.Run("no font selected", func(t *testing.T) {
		p := openPDF(t, buildPDF(
			"<< /Type /Catalog /Pages 2 0 R >>",
			"<< /Type /Pages /Kids [3 0 R] /Count 1 /Resources << /Font << /F1 << /Type /Font >> >> >> "+junk+" >>",
			"<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>",
			streamObj("BT (x) Tj ET"),
		)).Page(1)
		if got := allocated(func() { p.Content() }); got > 4<<20 {
			t.Errorf("Content allocated %d MB", got>>20)
		}
	})

	t.Run("one of many fonts selected", func(t *testing.T) {
		var fonts strings.Builder
		for i := range 200 {
			fmt.Fprintf(&fonts, "/F%d 5 0 R ", i)
		}
		p := openPDF(t, pagePDF("/Resources << /Font << "+fonts.String()+">> >>",
			streamObj("BT /F7 12 Tf (x) Tj ET"),
			"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica "+junk+" >>",
		)).Page(1)
		if got := allocated(func() { p.Content() }); got > 64<<20 {
			t.Errorf("Content allocated %d MB", got>>20)
		}
	})

	t.Run("undefined names", func(t *testing.T) {
		const n = 200000
		var distinct strings.Builder
		for i := range n {
			fmt.Fprintf(&distinct, "/%x 1 Tf ", i)
		}
		same := pageWithContent(strings.Repeat("/7 1 Tf ", n))
		base := allocated(func() { same.Content() })
		p := pageWithContent(distinct.String())
		if got := allocated(func() { p.Content() }); got > base+8<<20 {
			t.Errorf("Content allocated %d MB for distinct undefined names, %d MB for one repeated", got>>20, base>>20)
		}
	})
}

// TestCmapParsedOncePerReader verifies that a ToUnicode cmap shared by the
// pages of a file is parsed once, not once per page.
func TestCmapParsedOncePerReader(t *testing.T) {
	const pages = 50
	var cm strings.Builder
	cm.WriteString("1 begincodespacerange <0000> <FFFF> endcodespacerange\n")
	for blk := range 64 {
		cm.WriteString("100 beginbfchar\n")
		for i := range 100 {
			fmt.Fprintf(&cm, "<%04X> <%04X>\n", blk*100+i, 0x4E00+blk*100+i)
		}
		cm.WriteString("endbfchar\n")
	}
	var kids strings.Builder
	// Each page has its own font object, so only the cmap cache can share the parse.
	objs := []string{"<< /Type /Catalog /Pages 2 0 R >>", "", streamObj("BT /F1 12 Tf <00010002> Tj ET"),
		"null", streamObj(cm.String())}
	for i := range pages {
		fmt.Fprintf(&kids, "%d 0 R ", 6+2*i)
		objs = append(objs, fmt.Sprintf("<< /Type /Page /Parent 2 0 R /Contents 3 0 R /Resources << /Font << /F1 %d 0 R >> >> >>", 7+2*i),
			"<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H /ToUnicode 5 0 R >>")
	}
	objs[1] = fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", kids.String(), pages)
	r := openPDF(t, buildPDF(objs...))
	first := allocated(func() { r.Page(1).Content() })
	rest := allocated(func() {
		for i := 2; i <= pages; i++ {
			r.Page(i).Content()
		}
	})
	if rest > 8*first {
		t.Errorf("pages 2-%d allocated %d KB, page 1 %d KB", pages, rest>>10, first>>10)
	}

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 1; i <= pages; i++ {
				var s string
				for _, tx := range r.Page(i).Content().Text {
					s += tx.S
				}
				if s != "\u4e01\u4e02" {
					t.Errorf("page %d text = %q", i, s)
					return
				}
			}
		}()
	}
	wg.Wait()
}

// TestFontWidthsByteCodes verifies that a font's /Widths are resolved only
// as far as byte codes reach, however far /LastChar runs.
func TestFontWidthsByteCodes(t *testing.T) {
	const entries = 100000
	p := openPDF(t, pagePDF("/Resources << /Font << /F1 5 0 R >> >>",
		streamObj("BT /F1 12 Tf (a\377) Tj ET"),
		fmt.Sprintf("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /FirstChar 0 /LastChar %d /Widths 6 0 R >>", entries-1),
		"["+strings.Repeat("7 0 R ", entries)+"]",
		"500",
	)).Page(1)
	var text []Text
	if got := allocated(func() { text = p.Content().Text }); got > 16<<20 {
		t.Errorf("Content allocated %d MB", got>>20)
	}
	if len(text) != 2 || text[0].W != 6 || text[1].W != 6 {
		t.Errorf("got %+v, want two glyphs of width 6", text)
	}
}

// TestFontMetricsResolvedOnce verifies that Page.Content resolves a font's
// /Widths and the entries around it once, not once per glyph, as Word-style
// files keep /Widths in an indirect object.
func TestFontMetricsResolvedOnce(t *testing.T) {
	const glyphs = 20000
	p := openPDF(t, pagePDF("/Resources << /Font << /F1 5 0 R >> >>",
		streamObj("BT /F1 12 Tf ("+strings.Repeat("a", glyphs)+") Tj ET"),
		"<< /Type /Font /Subtype /Type1 /BaseFont 7 0 R /FirstChar 0 /LastChar 255 /Widths 6 0 R >>",
		"["+strings.Repeat("500 ", 2000)+"]",
		"/ABCDEF+Helvetica",
	)).Page(1)
	var text []Text
	if got := allocated(func() { text = p.Content().Text }); got > 32<<20 {
		t.Errorf("Content allocated %d MB", got>>20)
	}
	if len(text) != glyphs || text[0].W != 6 || text[0].Font != "Helvetica" {
		t.Errorf("got %d glyphs, first %+v; want %d of width 6 in Helvetica", len(text), text[0], glyphs)
	}
}

// TestInterpretByteCap verifies that content inflating past maxInterpretBytes
// is reported rather than read to the end: a few kilobytes of Flate can
// expand to gigabytes.
func TestInterpretByteCap(t *testing.T) {
	r := openPDF(t, pagePDF("", flateObj(strings.Repeat(" ", maxInterpretBytes+1))))
	if _, err := r.Page(1).GetPlainText(nil); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("GetPlainText: got %v, want the size cap reported", err)
	}
	// A cmap past the cap is reported as unreadable, not read in full and
	// then interpreted as no cmap at all.
	p, _ := run(t, func() { readCmap(rawStream(strings.Repeat(" ", maxInterpretBytes+1))) })
	if p == nil || !strings.Contains(fmt.Sprint(p), "exceeds") {
		t.Errorf("readCmap: got panic %v, want the size cap reported", p)
	}
}

// TestPageGlyphCap verifies that Page.Content stops at maxPageGlyphs instead
// of building a Text for every glyph a content stream shows.
func TestPageGlyphCap(t *testing.T) {
	p := pageWithContent("BT (" + strings.Repeat("A", maxPageGlyphs+1) + ") Tj ET")
	mustPanic(t, "glyphs", func() { p.Content() })
}

// TestGstackDepthCap verifies that Page.Content saves no graphics state for
// a q nested past maxGstackDepth, rather than one for every q, and still
// shows the text inside.
func TestGstackDepthCap(t *testing.T) {
	const n = 64 * maxGstackDepth
	p := pageWithContent(strings.Repeat("q ", n) + "BT (a) Tj ET" + strings.Repeat(" Q", n))
	var got uint64
	var text []Text
	mustNotCrash(t, func() { got = allocated(func() { text = p.Content().Text }) })
	if got > 16<<20 || len(text) != 1 {
		t.Errorf("Content allocated %d MB and showed %d texts, want 1", got>>20, len(text))
	}
}

// TestPageContentLimit verifies that the page content limit counts the
// decoded bytes of all of a page's content streams together, in each text
// extraction path, and that Interpret keeps its own cap.
func TestPageContentLimit(t *testing.T) {
	const limit = 1 << 10
	half := func(n int) string { return flateObj("BT (a) Tj ET" + strings.Repeat(" ", n-len("BT (a) Tj ET"))) }
	at := pagePDF("", "[5 0 R 6 0 R]", half(limit/2), half(limit/2))
	past := pagePDF("", "[5 0 R 6 0 R]", half(limit/2), half(limit/2+1))
	open := func(data []byte) Page {
		r, err := NewReaderOptions(bytes.NewReader(data), int64(len(data)), Options{Limits: Limits{PageContent: limit}})
		if err != nil {
			t.Fatal(err)
		}
		return r.Page(1)
	}
	if got := contentText(open(at)); got != "aa" {
		t.Errorf("content at the limit shows %q, want %q", got, "aa")
	}
	p := open(past)
	isLimit := func(err error) bool {
		var le LimitError
		return errors.As(err, &le) && le.Limit == "PageContent" && le.Max == limit
	}
	var err error
	func() {
		defer func() { err, _ = recover().(error) }()
		p.Content()
	}()
	if !isLimit(err) {
		t.Errorf("Content panicked with %v, want the page content limit", err)
	}
	if _, err := p.GetPlainText(nil); !isLimit(err) {
		t.Errorf("GetPlainText: got %v, want the page content limit", err)
	}
	if _, err := p.GetTextByRow(); !isLimit(err) {
		t.Errorf("GetTextByRow: got %v, want the page content limit", err)
	}
	ops := 0
	Interpret(p.V.Key("Contents"), func(stk *Stack, op string) { ops++ })
	if ops != 6 {
		t.Errorf("Interpret read %d operators, want 6", ops)
	}
}

// TestLimitErrorsKeepTheirType verifies that a limit passed, or a password
// needed, deep in a read reaches the caller as an error errors.As and
// errors.Is can find.
func TestLimitErrorsKeepTheirType(t *testing.T) {
	limit := func(name string) func(error) bool {
		return func(err error) bool {
			var le LimitError
			return errors.As(err, &le) && le.Limit == name
		}
	}
	budget := openPDF(t, pagePDF("", flateObj("BT (x) Tj ET")))
	budgetPage := budget.Page(1)
	budget.cache.budget.Store(16)
	glyphs := openPDF(t, pagePDF("", flateObj("BT (xyz) Tj ET")))
	glyphs.cache.glyphs.Store(2)
	password := openWith(t, encryptedPDF(cryptSpec{V: 4, R: 4, bits: 128, user: "secret", stmF: "Identity", strF: "Identity", ownCrypt: "StdCF"}, "BT (x) Tj ET", "", ""))
	tests := []struct {
		name string
		r    *Reader
		p    Page
		want func(error) bool
	}{
		{"decode budget", budget, budgetPage, limit("DecodeBudget")},
		{"document glyphs", glyphs, glyphs.Page(1), limit("DocGlyphs")},
		{"password", password, password.Page(1), func(err error) bool { return errors.Is(err, ErrInvalidPassword) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := tt.p.GetTextByRow(); !tt.want(err) {
				t.Errorf("GetTextByRow: got %v", err)
			}
			if _, err := tt.r.GetPlainText(); !tt.want(err) {
				t.Errorf("GetPlainText: got %v", err)
			}
		})
	}
	// The page glyph cap, through a recovered panic.
	p := pageWithContent("BT (" + strings.Repeat("A", maxPageGlyphs+1) + ") Tj ET")
	if _, err := p.GetPlainText(nil); !limit("PageGlyphs")(err) {
		t.Errorf("GetPlainText: got %v, want the page glyph cap", err)
	}
}
