package pdf

import (
	"bytes"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
)

// TestOpenMissingFile guards against the regression where os.Open failing
// used to call f.Close() on a nil *os.File, turning a simple "file not
// found" into a nil-pointer panic.
func TestOpenMissingFile(t *testing.T) {
	f, r, err := Open("testdata/does-not-exist.pdf")
	if err == nil {
		t.Fatal("expected error opening missing file, got nil")
	}
	if f != nil {
		t.Fatal("expected nil *os.File on open failure")
	}
	if r != nil {
		t.Fatal("expected nil *Reader on open failure")
	}
}

func TestNewReaderRejectsNegativeSize(t *testing.T) {
	var err error
	mustNotCrash(t, func() { _, err = NewReader(bytes.NewReader(nil), -1) })
	if err == nil || !strings.Contains(err.Error(), "too short") {
		t.Fatalf("err = %v, want 'too short' error", err)
	}
}

func TestNewReaderRejectsInvalidHeader(t *testing.T) {
	data := []byte("this is not a pdf at all")
	_, err := NewReader(bytes.NewReader(data), int64(len(data)))
	if err == nil || !strings.Contains(err.Error(), "invalid header") {
		t.Fatalf("err = %v, want 'invalid header' error", err)
	}
}

// TestLenientFileEnd verifies that a file opens with bytes after its %%EOF,
// however many, or with none at all.
func TestLenientFileEnd(t *testing.T) {
	for _, name := range []string{"pdf20.pdf", "ascii85_flate_chain.pdf", "rc4-40.pdf"} {
		data, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		want := fileText(t, data)
		tail := data[bytes.LastIndex(data, []byte("startxref")):]
		tests := []struct {
			name string
			data []byte
		}{
			{"junk after %%EOF", slices.Concat(data, []byte("<signature>\r\n trailing junk"))},
			{"nulls after %%EOF", slices.Concat(data, make([]byte, 512))},
			{"no %%EOF", bytes.TrimSuffix(bytes.TrimRight(data, "\r\n"), []byte("%%EOF"))},
			{"a stray startxref after the last", slices.Concat(data, []byte("startxref"))},
			{"no line after startxref", bytes.TrimRight(bytes.TrimSuffix(bytes.TrimRight(data, "\r\n"), []byte("%%EOF")), "\r\n")},
		}
		// The search reads 1,024-byte chunks back from the end, each starting
		// 1,014 bytes before the last: these put the startxref line across the
		// first two chunk boundaries at every alignment.
		for _, boundary := range []int{1024, 1024 + 1014} {
			for back := boundary - 12; back <= boundary+12; back++ {
				tests = append(tests, struct {
					name string
					data []byte
				}{fmt.Sprintf("startxref %d bytes from the end", back), slices.Concat(data, make([]byte, back-len(tail)))})
			}
		}
		for _, tt := range tests {
			t.Run(name+" "+tt.name, func(t *testing.T) {
				if got := fileText(t, tt.data); got != want {
					t.Errorf("text = %q, want %q", got, want)
				}
			})
		}
	}
}

// TestLenientFileStart verifies that a file opens with bytes before its
// header, so long as the header starts in the first 1,024 bytes, reading its
// offsets from the header.
func TestLenientFileStart(t *testing.T) {
	const window = 1024
	for _, name := range []string{"pdf20.pdf", "ascii85_flate_chain.pdf", "rc4-40.pdf"} {
		data, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		want := fileText(t, data)
		tests := []struct {
			name string
			junk []byte
			ok   bool
		}{
			{"a mail header", []byte("Content-Type: application/pdf\r\n\r\n"), true},
			{"a stray %PDF- before the header", []byte("%PDF-junk\n"), true},
			{"the header at the window's end", make([]byte, window), true},
			{"the header past the window", make([]byte, window+1), false},
		}
		for _, tt := range tests {
			t.Run(name+" "+tt.name, func(t *testing.T) {
				data := slices.Concat(tt.junk, data)
				_, err := NewReader(bytes.NewReader(data), int64(len(data)))
				if !tt.ok {
					if err == nil || !strings.Contains(err.Error(), "invalid header") {
						t.Errorf("err = %v, want invalid header", err)
					}
					return
				}
				if got := fileText(t, data); got != want {
					t.Errorf("text = %q, want %q", got, want)
				}
			})
		}
	}
}

// fileText returns the text of every page of data.
func fileText(t *testing.T, data []byte) string {
	t.Helper()
	r, err := NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	rd, err := r.GetPlainText()
	if err != nil {
		t.Fatal(err)
	}
	text, _ := io.ReadAll(rd)
	return string(text)
}

func TestNewReaderRejectsMissingStartXref(t *testing.T) {
	data := []byte("%PDF-1.4\n" + strings.Repeat("x", 200) + "\n%%EOF\n")
	_, err := NewReader(bytes.NewReader(data), int64(len(data)))
	if err == nil || !strings.Contains(err.Error(), "startxref") {
		t.Fatalf("err = %v, want missing startxref error", err)
	}
}

// encryptedPDFWithBadPassword builds a minimal single-object PDF whose trailer
// carries a Standard-security /Encrypt dictionary (V=1, R=2, 40-bit) with O and
// U values that do not match the empty password. NewReaderEncrypted must then
// consult the password callback, which returns "" to stop immediately.
func encryptedPDFWithBadPassword() []byte {
	// O and U must each be 32 bytes; ID can be any string.
	o := strings.Repeat("O", 32)
	u := strings.Repeat("U", 32)
	id := strings.Repeat("I", 16)

	var pdf bytes.Buffer
	pdf.WriteString("%PDF-1.4\n")
	xrefOffset := pdf.Len()
	pdf.WriteString("xref\n0 1\n0000000000 65535 f \n")
	fmt.Fprintf(&pdf, "trailer\n<< /Size 1 /ID [(%s)] /Encrypt << /Filter /Standard /V 1 /R 2 /Length 40 /O (%s) /U (%s) /P 0 >> >>\n", id, o, u)
	fmt.Fprintf(&pdf, "startxref\n%d\n%%%%EOF\n", xrefOffset)
	return pdf.Bytes()
}

func TestNewReaderEncryptedStopsOnEmptyPassword(t *testing.T) {
	var calls int
	pw := func() string {
		calls++
		return ""
	}

	data := encryptedPDFWithBadPassword()
	_, err := NewReaderEncrypted(bytes.NewReader(data), int64(len(data)), pw)
	if err != ErrInvalidPassword {
		t.Fatalf("err = %v, want ErrInvalidPassword", err)
	}
	if calls != 1 {
		t.Fatalf("pw called %d times, want 1 (empty string should stop immediately)", calls)
	}
}

func TestEnsureXrefLen(t *testing.T) {
	var table []xref
	table = ensureXrefLen(table, 3, 8)
	if len(table) != 4 || cap(table) < 4 {
		t.Fatalf("len/cap = %d/%d, want len 4", len(table), cap(table))
	}
	table[3] = xref{ptr: objptr{id: 3}}
	// Already-large-enough table is returned unchanged.
	table2 := ensureXrefLen(table, 1, 8)
	if len(table2) != len(table) || table2[3].ptr.id != 3 {
		t.Fatal("ensureXrefLen mutated an already-sufficient table")
	}
	// Doubling would pass the limit, so the table is left as it is.
	table3 := ensureXrefLen(make([]xref, 4), 4, 6)
	if len(table3) != 4 || cap(table3) != 4 {
		t.Fatalf("len/cap = %d/%d, want 4/4", len(table3), cap(table3))
	}
}

const helloContent = "BT /F1 12 Tf 72 700 Td (Hello) Tj ET"

// contentFileText returns the Content text of every page of data.
func contentFileText(t *testing.T, data []byte) string {
	t.Helper()
	r := openPDF(t, data)
	var b strings.Builder
	for i := range r.NumPage() {
		b.WriteString(contentText(r.Page(i + 1)))
	}
	return b.String()
}

// TestTrailerSizeTooSmall verifies that a trailer /Size below the file's
// object numbers, a writer's miscount, drops no entry the table lists, as in
// pdf.js, poppler, and MuPDF.
func TestTrailerSizeTooSmall(t *testing.T) {
	data := bytes.Replace(pagePDF("", streamObj(helloContent)), []byte("/Size 5"), []byte("/Size 1"), 1)
	if got := contentFileText(t, data); got != "Hello" {
		t.Errorf("text = %q, want %q", got, "Hello")
	}
}

// TestStartxrefFarFromEnd verifies that padding or junk after %%EOF, here
// past the last 1,024 bytes Acrobat searches, never hides the startxref, as
// in pdf.js, poppler, and MuPDF.
func TestStartxrefFarFromEnd(t *testing.T) {
	data := pagePDF("", streamObj(helloContent))
	for _, tc := range []struct {
		name string
		tail []byte
	}{{"nulls", make([]byte, 2048)}, {"junk", bytes.Repeat([]byte("junk\n"), 2200)}} {
		t.Run(tc.name, func(t *testing.T) {
			if got := contentFileText(t, slices.Concat(data, tc.tail)); got != "Hello" {
				t.Errorf("text = %q, want %q", got, "Hello")
			}
		})
	}
}

// A countingReaderAt records the bytes read through it and the furthest
// offset a read reached.
type countingReaderAt struct {
	r        io.ReaderAt
	n, reach int64
}

func (c *countingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	c.n += int64(len(p))
	c.reach = max(c.reach, off+int64(len(p)))
	return c.r.ReadAt(p, off)
}

// TestStartxrefSearchBounded verifies that a file with no startxref is
// refused having read each byte of its declared size about once, and none
// past it.
func TestStartxrefSearchBounded(t *testing.T) {
	data := pagePDF("", streamObj(helloContent))
	i := bytes.LastIndex(data, []byte("startxref"))
	body := slices.Concat(data[:i], make([]byte, 1<<20))
	rd := &countingReaderAt{r: bytes.NewReader(slices.Concat(body, data[i:]))}
	size := int64(len(body))
	if _, err := NewReader(rd, size); err == nil || !strings.Contains(err.Error(), "startxref") {
		t.Errorf("err = %v, want missing startxref", err)
	}
	if rd.reach > size {
		t.Errorf("read up to %d, past the declared size %d", rd.reach, size)
	}
	if most := size + size/100 + 1<<12; rd.n > most {
		t.Errorf("read %d bytes of %d, want at most %d", rd.n, size, most)
	}
}

// appendXrefStream appends to data an update ending in an xref stream, object
// num, holding rows (an object number's three fields under /W [1 4 2]), a row
// for itself, and /Prev prev.
func appendXrefStream(data []byte, num int, rows map[int][3]int, prev int) []byte {
	rows[num] = [3]int{1, len(data), 0}
	var index, e bytes.Buffer
	for _, n := range slices.Sorted(maps.Keys(rows)) {
		r := rows[n]
		fmt.Fprintf(&index, "%d 1 ", n)
		e.Write([]byte{byte(r[0]), byte(r[1] >> 24), byte(r[1] >> 16), byte(r[1] >> 8), byte(r[1]), byte(r[2] >> 8), byte(r[2])})
	}
	data = fmt.Appendf(data, "%d 0 obj\n<< /Type /XRef /Size %d /W [1 4 2] /Index [%s] /Root 1 0 R /Prev %d /Length %d >>\nstream\n%s\nendstream\nendobj\n",
		num, num+1, index.String(), prev, e.Len(), e.String())
	return fmt.Appendf(data, "startxref\n%d\n%%%%EOF\n", rows[num][1])
}

// TestXrefStreamOverTable verifies that an incremental update ending in an
// xref stream reads over a file with a table, each section read as what it
// is as in pdf.js, poppler, and MuPDF, and that the update's entries win.
func TestXrefStreamOverTable(t *testing.T) {
	const updated = "BT /F1 12 Tf 72 700 Td (Updated) Tj ET"
	base := pagePDF("", streamObj(helloContent))
	table := bytes.Index(base, []byte("\nxref\n")) + 1

	t.Run("content replaced", func(t *testing.T) {
		data := slices.Clone(base)
		content := len(data)
		data = fmt.Appendf(data, "4 0 obj\n%s\nendobj\n", streamObj(updated))
		data = appendXrefStream(data, 6, map[int][3]int{4: {1, content, 0}}, table)
		if got := contentFileText(t, data); got != "Updated" {
			t.Errorf("text = %q, want %q", got, "Updated")
		}
	})

	// The update gives the page index 0 in its object stream, which a table
	// row took for an unset entry.
	t.Run("page replaced in an object stream", func(t *testing.T) {
		data := slices.Clone(base)
		content := len(data)
		data = fmt.Appendf(data, "6 0 obj\n%s\nendobj\n", streamObj(updated))
		objStm := len(data)
		const page = "3 0 << /Type /Page /Parent 2 0 R /Contents 6 0 R >>"
		data = fmt.Appendf(data, "7 0 obj\n<< /Type /ObjStm /N 1 /First 4 /Length %d >>\nstream\n%s\nendstream\nendobj\n", len(page), page)
		data = appendXrefStream(data, 8, map[int][3]int{3: {2, 7, 0}, 6: {1, content, 0}, 7: {1, objStm, 0}}, table)
		if got := contentFileText(t, data); got != "Updated" {
			t.Errorf("text = %q, want %q", got, "Updated")
		}
	})
}

// TestXrefTableOverStream verifies that an incremental update ending in a
// table reads over a file with an xref stream, and that the update's entries
// win.
func TestXrefTableOverStream(t *testing.T) {
	data := xrefStreamFile(
		testObj{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
		testObj{num: 2, body: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		testObj{num: 3, body: "<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>"},
		testObj{num: 4, body: streamObj(helloContent)})
	var stream int
	fmt.Sscanf(string(data[bytes.LastIndex(data, []byte("startxref")):]), "startxref\n%d", &stream)
	content := len(data)
	data = fmt.Appendf(data, "4 0 obj\n%s\nendobj\n", streamObj("BT /F1 12 Tf 72 700 Td (Updated) Tj ET"))
	table := len(data)
	data = fmt.Appendf(data, "xref\n4 1\n%010d 00000 n \ntrailer\n<< /Size 6 /Root 1 0 R /Prev %d >>\nstartxref\n%d\n%%%%EOF\n", content, stream, table)
	if got := contentFileText(t, data); got != "Updated" {
		t.Errorf("text = %q, want %q", got, "Updated")
	}
}

// TestXrefPrevStreamSizeUndercount verifies that an update whose /Size
// undercounts the objects reads over an xref stream whose /Size is larger,
// as the same miscount reads over a table: /Size bounds nothing a chain
// reads.
func TestXrefPrevStreamSizeUndercount(t *testing.T) {
	base := xrefStreamFile(
		testObj{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
		testObj{num: 2, body: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
		testObj{num: 3, body: "<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>"},
		testObj{num: 4, body: streamObj(helloContent)})
	var stream int
	fmt.Sscanf(string(base[bytes.LastIndex(base, []byte("startxref")):]), "startxref\n%d", &stream)
	content := len(base)
	base = fmt.Appendf(base, "4 0 obj\n%s\nendobj\n", streamObj("BT /F1 12 Tf 72 700 Td (Updated) Tj ET"))

	table := fmt.Appendf(slices.Clone(base), "xref\n4 1\n%010d 00000 n \ntrailer\n<< /Size 5 /Root 1 0 R /Prev %d >>\nstartxref\n%d\n%%%%EOF\n",
		content, stream, len(base))
	// The update stream's /Size is 7; 5 keeps every offset.
	newer := bytes.Replace(appendXrefStream(slices.Clone(base), 6, map[int][3]int{4: {1, content, 0}}, stream), []byte("/Size 7"), []byte("/Size 5"), 1)
	for name, data := range map[string][]byte{"a table": table, "a stream": newer} {
		if got := contentFileText(t, data); got != "Updated" {
			t.Errorf("%s with /Size 5 over a stream with /Size 6: text = %q, want %q", name, got, "Updated")
		}
	}
}

// TestFreeXrefEntryWins verifies that an update's table marking an object
// free hides an older section's entry for it, table or stream, as pdf.js
// keeps a free entry: the object was deleted.
func TestFreeXrefEntryWins(t *testing.T) {
	for name, base := range map[string][]byte{
		"over a table": pagePDF("", streamObj(helloContent), "(deleted)"),
		"over a stream": xrefStreamFile(
			testObj{num: 1, body: "<< /Type /Catalog /Pages 2 0 R >>"},
			testObj{num: 2, body: "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"},
			testObj{num: 3, body: "<< /Type /Page /Parent 2 0 R /Contents 4 0 R >>"},
			testObj{num: 4, body: streamObj(helloContent)},
			testObj{num: 5, body: "(deleted)"}),
	} {
		t.Run(name, func(t *testing.T) {
			var prev int
			fmt.Sscanf(string(base[bytes.LastIndex(base, []byte("startxref")):]), "startxref\n%d", &prev)
			data := fmt.Appendf(slices.Clone(base), "xref\n0 1\n0000000000 65535 f \n5 1\n0000000000 00001 f \ntrailer\n<< /Size 7 /Root 1 0 R /Prev %d >>\nstartxref\n%d\n%%%%EOF\n",
				prev, len(base))
			r := openPDF(t, data)
			if v := r.resolve(objptr{}, objptr{5, 0}); !v.IsNull() {
				t.Errorf("deleted object 5 resolves to %v, want null", v)
			}
			if got := contentText(r.Page(1)); got != "Hello" {
				t.Errorf("text = %q, want %q", got, "Hello")
			}
		})
	}
}

// TestFreeXrefHeadNumberedOne verifies that an update whose free head is
// numbered 1 does not hide object 1, the catalog.
func TestFreeXrefHeadNumberedOne(t *testing.T) {
	base := pagePDF("", streamObj(helloContent))
	var prev int
	fmt.Sscanf(string(base[bytes.LastIndex(base, []byte("startxref")):]), "startxref\n%d", &prev)
	data := fmt.Appendf(slices.Clone(base), "xref\n1 1\n0000000000 65535 f \ntrailer\n<< /Size 5 /Root 1 0 R /Prev %d >>\nstartxref\n%d\n%%%%EOF\n",
		prev, len(base))
	if got := contentText(openPDF(t, data).Page(1)); got != "Hello" {
		t.Errorf("text = %q, want %q", got, "Hello")
	}
}
