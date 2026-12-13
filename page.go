// Copyright 2014 The Go Authors.  All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package pdf

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"math"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
)

// The structures a PDF uses to describe pages and outlines are graphs of
// object references, not trees, so a file can point them back at themselves.
// The traversals below are bounded to stop a cycle from looping forever, or
// from recursing until the goroutine stack is exhausted, which is a fatal
// error that a caller cannot recover from.
const (
	// maxPageTreeDepth bounds a descent through /Kids. Real page trees are
	// broad and shallow.
	maxPageTreeDepth = 1024

	// maxPageTreeNodes bounds the /Kids entries, and so the pages, a lazy
	// page tree walk visits.
	maxPageTreeNodes = 1 << 20

	// maxInheritDepth bounds a walk up a chain of /Parent links, counting the
	// page itself. A page at the bottom of the deepest tree Page accepts has
	// maxPageTreeDepth ancestors, all of which may carry inherited entries.
	maxInheritDepth = maxPageTreeDepth + 1

	// maxOutlineDepth and maxOutlineNodes bound an outline of distinct
	// items, deep or wide.
	maxOutlineDepth = 128
	maxOutlineNodes = 1 << 16

	// maxOutlineTitleBytes bounds the outline's titles in all, since items
	// can share one long title by reference.
	maxOutlineTitleBytes = 1 << 20

	// maxCmapDst bounds a ToUnicode destination string, the CMap format's
	// own limit; one code otherwise expands to megabytes.
	maxCmapDst = 512

	// maxCmapEntries bounds the codespace ranges, bfchar and bfrange entries
	// one cmap keeps; a full CID table maps 65,536 glyphs.
	maxCmapEntries = 1 << 17

	// maxCIDWidths bounds the widths read from a CIDFont's /W; a full one
	// lists about 100 thousand.
	maxCIDWidths = 1 << 17

	// maxPageGlyphs bounds the glyphs, Texts, and Rects text extraction
	// builds for one page, about 64 bytes each. A dense real page holds under
	// ten thousand; an inflated content stream can show millions from a few
	// kilobytes.
	maxPageGlyphs = 1 << 18

	// maxDocGlyphs is the default Limits.DocGlyphs: about 3,500 pages of a
	// book at 2,400 glyphs a page, or 1,700 of two-column text at 4,900.
	maxDocGlyphs = 32 * maxPageGlyphs

	// maxGstackDepth bounds the graphics states q saves in Page.Content; a q
	// past it saves none. Each is 400 bytes, so a stream of q from a few
	// kilobytes would otherwise hold gigabytes.
	maxGstackDepth = 1 << 10
)

// A Page represent a single page in a PDF file.
// The methods interpret a Page dictionary stored in V.
type Page struct {
	V Value
	// inherited, when set, is the /Resources entry the page inherits from the
	// page tree, found as the tree was walked, so that Resources need not
	// parse the page's ancestors again.
	inherited *unresolved
	// num is the page's number in its Reader's page list, or 0 for a Page
	// built by hand, which the glyph budget then charges for every read.
	num int
}

// An unresolved value is resolved only when asked for, so that a value many
// pages share is not kept parsed for each of them.
type unresolved struct {
	parent objptr
	x      object
}

// Page returns the page for the given page number.
// Page numbers are indexed starting at 1, not 0.
// If the page is not found, Page returns a Page with p.V.IsNull().
func (r *Reader) Page(num int) Page {
	pages := r.pages()
	if num < 1 || num > len(pages) {
		return Page{}
	}
	e := pages[num-1]
	return Page{V: r.resolve(e.parent, e.kid), inherited: e.resources, num: num}
}

// NumPage returns the number of pages in the PDF file: those its page tree
// lists, whatever its /Count claims. A Reader from NewReaderOptions refuses a
// tree past its limits as it opens; any other skips what passes its caps or
// fails to parse.
func (r *Reader) NumPage() int {
	return len(r.pages())
}

// A pageEntry is a page the page tree lists. It keeps the /Kids entry rather
// than the parsed page, which Page parses again, so that a tree listing a
// million small pages does not hold them all.
type pageEntry struct {
	parent    objptr
	kid       object
	resources *unresolved
}

// pages returns the pages the page tree lists, in order, walking the tree
// once per Reader.
func (r *Reader) pages() []pageEntry {
	if r.cache == nil {
		return r.walkPages()
	}
	return r.cache.pages.get(r.walkPages)
}

// walkPages lists the pages of the page tree. A /Kids entry referring to a
// node or page already listed is skipped: a node listed twice at each level
// would make a tree of 33 objects hold 2^31 pages, and one listing an
// ancestor would make a cycle.
func (r *Reader) walkPages() []pageEntry {
	w := pageWalk{seen: make(map[objptr]bool), strict: r.strictPages, maxPages: math.MaxInt, maxNodes: maxPageTreeNodes}
	if w.strict {
		w.maxPages = r.limits.orDefaults().Pages
		w.maxNodes = math.MaxInt
		if w.maxPages <= math.MaxInt/2 {
			w.maxNodes = 2 * w.maxPages
		}
	}
	w.walk(r.Trailer().Key("Root").Key("Pages"), new(unresolved), 1)
	return w.pages
}

// A pageWalk lists a page tree's pages. A strict walk, a NewReaderOptions
// Reader's, panics with a LimitError at each cap and stops at a page only a
// password opens; a lazy one skips past them as past a kid that fails to
// parse, so that an upstream caller's NumPage loop meets no new panic.
type pageWalk struct {
	seen               map[objptr]bool
	strict             bool
	nodes              int
	pages              []pageEntry
	maxPages, maxNodes int
}

func (w *pageWalk) walk(node Value, resources *unresolved, depth int) {
	if node.Key("Type").Name() != "Pages" {
		return
	}
	if depth > maxPageTreeDepth {
		if w.strict {
			panic(LimitError{"PageTreeDepth", maxPageTreeDepth})
		}
		return
	}
	if d, _ := node.data.(dict); d["Resources"] != nil {
		resources = &unresolved{node.ptr, d["Resources"]}
	}
	kids := node.Key("Kids")
	entries, _ := kids.data.(array)
	for i, x := range entries {
		if w.nodes++; w.nodes > w.maxNodes {
			if w.strict {
				panic(LimitError{"PageTreeNodes", int64(w.maxNodes)})
			}
			return
		}
		// PDF 32000 7.7.3.2 allows only references, and an inline kid
		// would be held at every level the walk descends through.
		ref, ok := x.(objptr)
		if !ok || w.seen[ref] {
			continue
		}
		w.seen[ref] = true
		w.kid(kids, i, x, resources, depth)
	}
}

// kid walks kids' entry i, skipping it if it fails to parse, so that one
// malformed node or page loses only the pages under it. A runtime error is a
// bug, not malformed input, and is raised again; so, in a strict walk, are a
// LimitError and ErrInvalidPassword, which refuse the file.
func (w *pageWalk) kid(kids Value, i int, x object, resources *unresolved, depth int) {
	defer func() {
		if e := recover(); e != nil {
			if _, ok := e.(runtime.Error); ok {
				panic(e)
			}
			if err, ok := e.(error); ok && w.strict && refuses(err) {
				panic(e)
			}
		}
	}()
	kid := kids.Index(i)
	switch kid.Key("Type").Name() {
	case "Pages":
		w.walk(kid, resources, depth+1)
	case "Page":
		if len(w.pages) >= w.maxPages {
			panic(LimitError{"Pages", int64(w.maxPages)})
		}
		w.pages = append(w.pages, pageEntry{kids.ptr, x, resources})
	}
}

// refuses reports whether err refuses the whole file rather than the one
// object being read: a limit passed, or a password needed.
func refuses(err error) bool {
	return errors.As(err, new(LimitError)) || errors.Is(err, ErrInvalidPassword)
}

// GetPlainText returns all the text in the PDF file
func (r *Reader) GetPlainText() (reader io.Reader, err error) {
	// NumPage and Page panic on malformed input; Page.GetPlainText recovers
	// its own.
	defer func() {
		if e := recover(); e != nil {
			reader, err = nil, recoveredError(e)
		}
	}()

	pages := r.NumPage()
	var buf bytes.Buffer
	for i := 1; i <= pages; i++ {
		text, err := r.Page(i).GetPlainText(nil)
		if err != nil {
			return nil, err
		}
		buf.WriteString(text)
	}
	return &buf, nil
}

// GetStyledTexts returns list all sentences in an array, that are included styles
func (r *Reader) GetStyledTexts() (sentences []Text, err error) {
	// Page.Content has no way to report a malformed content stream, so catch
	// its panics here rather than letting them reach the caller.
	defer func() {
		if e := recover(); e != nil {
			sentences, err = nil, recoveredError(e)
		}
	}()

	totalPage := r.NumPage()
	for pageIndex := 1; pageIndex <= totalPage; pageIndex++ {
		p := r.Page(pageIndex)
		if p.V.Key("Contents").Kind() == Null {
			continue
		}
		// lastTextStyle is the sentence's first Text; s holds its text.
		var lastTextStyle Text
		var s strings.Builder
		texts := p.Content().Text
		for _, text := range texts {
			if lastTextStyle == (Text{}) {
				lastTextStyle = text
				s.WriteString(text.S)
				continue
			}

			if IsSameSentence(lastTextStyle, text) {
				s.WriteString(text.S)
			} else {
				lastTextStyle.S = s.String()
				sentences = append(sentences, lastTextStyle)
				lastTextStyle = text
				s.Reset()
				s.WriteString(text.S)
			}
		}
		if s.Len() > 0 {
			lastTextStyle.S = s.String()
			sentences = append(sentences, lastTextStyle)
		}
	}

	return sentences, err
}

func (p Page) findInherited(key string) Value {
	v := p.V
	for depth := 0; !v.IsNull() && depth < maxInheritDepth; depth++ {
		if r := v.Key(key); !r.IsNull() {
			return r
		}
		v = v.Key("Parent")
	}
	return Value{}
}

/*
func (p Page) MediaBox() Value {
	return p.findInherited("MediaBox")
}

func (p Page) CropBox() Value {
	return p.findInherited("CropBox")
}
*/

// Resources returns the resources dictionary associated with the page.
func (p Page) Resources() Value {
	if p.inherited == nil {
		return p.findInherited("Resources")
	}
	if v := p.V.Key("Resources"); !v.IsNull() {
		return v
	}
	return p.V.r.resolve(p.inherited.parent, p.inherited.x)
}

// Fonts returns a list of the fonts associated with the page.
func (p Page) Fonts() []string {
	return p.Resources().Key("Font").Keys()
}

// Font returns the font with the given name associated with the page.
func (p Page) Font(name string) Font {
	return Font{V: p.Resources().Key("Font").Key(name), m: new(cached[*fontMetrics])}
}

// pageFonts resolves a page's fonts by name as its text operators select
// them, each once: the /Font dictionary on the first selection, and a font on
// its own first, since a page may name thousands it never shows.
type pageFonts struct {
	page   Page
	dict   Value
	looked bool
	fonts  map[string]*Font
}

// A glyphBudget counts the glyphs one read of a page shows, or the values it
// builds for them, against maxPageGlyphs and its Reader's Limits.DocGlyphs.
// The document budget is charged only for glyphs past paid, so that reading
// a page again, by any method, costs what its longest completed read cost.
type glyphBudget struct {
	r    *Reader
	n    int
	page int // Page.num
	paid int // the most glyphs a completed read of the page has shown
}

func (p Page) glyphBudget() glyphBudget {
	g := glyphBudget{r: p.V.r, page: p.num}
	if c := g.cache(); c != nil && g.page > 0 {
		c.mu.Lock()
		g.paid = c.shown[g.page]
		c.mu.Unlock()
	}
	return g
}

func (g *glyphBudget) cache() *readerCache {
	if g.r == nil {
		return nil
	}
	return g.r.cache
}

func (g *glyphBudget) spend(n int) {
	if g.n += n; g.n > maxPageGlyphs {
		panic(LimitError{"PageGlyphs", maxPageGlyphs})
	}
	if c := g.cache(); c != nil {
		if over := min(n, g.n-g.paid); over > 0 && c.glyphs.Add(-int64(over)) < 0 {
			panic(LimitError{"DocGlyphs", g.r.limits.orDefaults().DocGlyphs})
		}
	}
}

// left returns how many more glyphs the page may show.
func (g *glyphBudget) left() int {
	n := maxPageGlyphs - g.n
	if c := g.cache(); c != nil {
		n = min(n, max(0, g.paid-g.n)+int(min(int64(n), max(0, c.glyphs.Load()))))
	}
	return n
}

// done records a read that reached the end of the page. One a limit cut
// short records nothing, so the next read of the page is charged again.
func (g *glyphBudget) done() {
	if c := g.cache(); c != nil && g.page > 0 && g.n > g.paid {
		c.mu.Lock()
		if c.shown == nil {
			c.shown = make(map[int]int)
		}
		c.shown[g.page] = max(c.shown[g.page], g.n)
		c.mu.Unlock()
	}
}

// noFont is the font of a name the page does not define. Its encoding is set
// so that Encoder never writes to the shared value.
var noFont = Font{enc: &byteEncoder{table: &pdfDocEncoding}}

// lookup returns the font named name, or noFont for a name whose entry is
// null, with false if the page has no entry for it at all. An undefined name
// is not remembered: a content stream can select millions of them.
func (pf *pageFonts) lookup(fontName string) (*Font, bool) {
	if f, ok := pf.fonts[fontName]; ok {
		return f, true
	}
	if !pf.looked {
		pf.dict = pf.page.Resources().Key("Font")
		pf.looked = true
		pf.fonts = make(map[string]*Font)
	}
	f, ok := font(pf.dict, fontName)
	if ok {
		pf.fonts[fontName] = f
	}
	return f, ok
}

// font returns the font that entry key of the /Font dictionary fonts names,
// or noFont for a null entry, with false if fonts has no entry key. A font
// object is parsed once per Reader, however many names and pages share it.
func font(fonts Value, key string) (*Font, bool) {
	d, _ := fonts.data.(dict)
	x, ok := d[name(key)]
	if !ok {
		return &noFont, false
	}
	load := func() *Font {
		v := fonts.r.resolve(fonts.ptr, x)
		if v.IsNull() {
			return &noFont
		}
		f := &Font{V: v, m: new(cached[*fontMetrics])}
		// Set before the font is shared, since Encoder writes it.
		f.Encoder()
		return f
	}
	ptr, isRef := x.(objptr)
	if isRef {
		return cacheEntry(fonts.r.cache, &fonts.r.cache.fonts, ptr).get(load), true
	}
	return load(), true
}

// A Font represent a font in a PDF file.
// The methods interpret a Font dictionary stored in V.
type Font struct {
	V   Value
	enc TextEncoding
	// m, when set, keeps the entries Page.Content reads per glyph, so that
	// each is resolved once rather than per glyph.
	m *cached[*fontMetrics]
}

type fontMetrics struct {
	base        string
	first, last int
	widths      []float64   // for codes first onward
	cid         *cidMetrics // for a Type0 font, whose codes select CIDs
	identity    bool        // for a Type0 font, codes are CIDs
}

type cidMetrics struct {
	dw   float64
	runs []widthRun // sorted by first
	// adobeCJK marks one of the four Adobe collections whose CIDs are not
	// Unicode values.
	adobeCJK bool
}

type widthRun struct {
	first, last int
	w           float64   // when ws is nil
	ws          []float64 // widths of first..last
}

// cidMetricsOf returns the metrics of Type0 font f's descendant font, read
// once per Reader however many Type0 fonts share it.
func cidMetricsOf(f Value) *cidMetrics {
	fonts := f.Key("DescendantFonts")
	load := func() *cidMetrics { return loadCIDMetrics(fonts.Index(0)) }
	if a, _ := fonts.data.(array); len(a) > 0 {
		if ptr, ok := a[0].(objptr); ok {
			return cacheEntry(f.r.cache, &f.r.cache.cids, ptr).get(load)
		}
	}
	return load()
}

func loadCIDMetrics(d Value) *cidMetrics {
	m := &cidMetrics{dw: 1000}
	if info := d.Key("CIDSystemInfo"); info.Key("Registry").RawString() == "Adobe" {
		switch info.Key("Ordering").RawString() {
		case "GB1", "CNS1", "Japan1", "Korea1":
			m.adobeCJK = true
		}
	}
	if dw := d.Key("DW"); dw.Kind() == Integer || dw.Kind() == Real {
		m.dw = dw.Float64()
	}
	// /W holds runs of "c [w1 w2 ...]" and "cfirst clast w", read up to the
	// first malformed one.
	w := d.Key("W")
	for i, widths := 0, 0; i+1 < w.Len() && widths < maxCIDWidths; {
		c, next := w.Index(i), w.Index(i+1)
		if c.Kind() != Integer {
			break
		}
		r := widthRun{first: int(c.Int64())}
		if next.Kind() == Array {
			r.ws = make([]float64, min(next.Len(), maxCIDWidths-widths))
			for j := range r.ws {
				r.ws[j] = next.Index(j).Float64()
			}
			r.last = r.first + len(r.ws) - 1
			i += 2
		} else {
			if next.Kind() != Integer || i+2 >= w.Len() {
				break
			}
			r.last, r.w = int(next.Int64()), w.Index(i+2).Float64()
			i += 3
		}
		widths += max(1, len(r.ws))
		m.runs = append(m.runs, r)
	}
	slices.SortStableFunc(m.runs, func(a, b widthRun) int { return cmp.Compare(a.first, b.first) })
	return m
}

// width returns the width of CID cid, or /DW if /W gives none or cid is -1.
func (m *cidMetrics) width(cid int) float64 {
	i := sort.Search(len(m.runs), func(i int) bool { return m.runs[i].first > cid }) - 1
	if cid < 0 || i < 0 || cid > m.runs[i].last {
		return m.dw
	}
	r := m.runs[i]
	if r.ws != nil {
		return r.ws[cid-r.first]
	}
	return r.w
}

// metrics returns f's metrics, loading them on first use, or nil if f does
// not keep them.
func (f Font) metrics() *fontMetrics {
	if f.m == nil {
		return nil
	}
	return f.m.get(f.loadMetrics)
}

func (f Font) loadMetrics() *fontMetrics {
	m := new(fontMetrics)
	m.base = f.V.Key("BaseFont").Name()
	m.first, m.last = int(f.V.Key("FirstChar").Int64()), int(f.V.Key("LastChar").Int64())
	if m.last >= m.first {
		w := f.V.Key("Widths")
		n := w.Len()
		if span := m.last - m.first; span >= 0 && span < n {
			n = span + 1
		}
		// Page.Content asks only for the widths of byte codes.
		n = min(n, max(0, 256-m.first))
		m.widths = make([]float64, n)
		for i := range m.widths {
			m.widths[i] = w.Index(i).Float64()
		}
	}
	if f.V.Key("Subtype").Name() == "Type0" {
		m.cid = cidMetricsOf(f.V)
		m.identity = f.V.Key("Encoding").Name() == "Identity-H"
	}
	return m
}

// BaseFont returns the font's name (BaseFont property).
func (f Font) BaseFont() string {
	if m := f.metrics(); m != nil {
		return m.base
	}
	return f.V.Key("BaseFont").Name()
}

// FirstChar returns the code point of the first character in the font.
func (f Font) FirstChar() int {
	if m := f.metrics(); m != nil {
		return m.first
	}
	return int(f.V.Key("FirstChar").Int64())
}

// LastChar returns the code point of the last character in the font.
func (f Font) LastChar() int {
	if m := f.metrics(); m != nil {
		return m.last
	}
	return int(f.V.Key("LastChar").Int64())
}

// Widths returns the widths of the glyphs in the font.
// In a well-formed PDF, len(f.Widths()) == f.LastChar()+1 - f.FirstChar().
func (f Font) Widths() []float64 {
	x := f.V.Key("Widths")
	var out []float64
	for i := 0; i < x.Len(); i++ {
		out = append(out, x.Index(i).Float64())
	}
	return out
}

// Width returns the width of the given code point, or for a Type0 font
// the width of the given CID.
func (f Font) Width(code int) float64 {
	if m := f.metrics(); m != nil {
		if m.cid != nil {
			return m.cid.width(code)
		}
		if i := code - m.first; i >= 0 && i < len(m.widths) {
			return m.widths[i]
		}
		return 0
	}
	first := f.FirstChar()
	last := f.LastChar()
	if code < first || last < code {
		return 0
	}
	return f.V.Key("Widths").Index(code - first).Float64()
}

// Encoder returns the encoding between font code point sequences and UTF-8.
//
// The receiver is a pointer so the parsed encoding is cached on the Font;
// with a value receiver the assignment to f.enc would be discarded with the
// copy, defeating the caching entirely.
func (f *Font) Encoder() TextEncoding {
	if f.enc == nil { // caching the Encoder so we don't have to continually parse charmap
		f.enc = f.getEncoder()
	}
	return f.enc
}

func (f Font) getEncoder() TextEncoding {
	if f.V.Key("Subtype").Name() == "Type0" {
		return f.type0Encoding()
	}
	return f.simpleEncoding()
}

// type0Encoding decodes a Type0 font through its ToUnicode cmap whatever its
// /Encoding names, since the cmap is the only map to Unicode it has. With no
// cmap that maps a code, a missing, rejected, or empty one alike, it follows
// pdf.js's buildToUnicode as far as the tables here reach; each branch below
// says where it parts.
func (f Font) type0Encoding() TextEncoding {
	toUnicode := f.V.Key("ToUnicode")
	if toUnicode.Kind() == Stream {
		if m := toUnicode.r.streamCmap(toUnicode); m.mapsAny() {
			return m
		}
	}
	enc := f.V.Key("Encoding")
	embedded := enc.Kind() == Stream
	switch name := enc.Name(); {
	case name == "UniGB-UCS2-H":
		return &ucs2Encoder{}
	case name == "GBK-EUC-H" || name == "GBK-EUC-V":
		return gbkEncoder{}
	case enc.Kind() == Null && toUnicode.Kind() != Stream:
		// pdf.js shows no text of a font with no /Encoding; this is the
		// decoding it has had here.
		return &byteEncoder{table: &pdfDocEncoding}
	case !embedded && !isIdentityCMap(name):
		// Mostly a predefined CMap of another encoding, whose codes no
		// table here reads.
		return &nopEncoder{}
	}
	// pdf.js takes /ToUnicode /Identity-H at its word in any collection.
	cjk := false
	if !isIdentityCMap(toUnicode.Name()) {
		orSkip(func() { cjk = cidMetricsOf(f.V).adobeCJK })
	}
	switch {
	case !cjk && embedded:
		return &cidEncoder{embeddedCodes(enc), true}
	case !cjk:
		return &cidEncoder{twoByteCodes, true}
	case embedded:
		// Mostly a copy of a predefined CMap, read as one is above: its
		// bytes keep what ASCII its codes hold.
		return &nopEncoder{}
	}
	// pdf.js maps these CIDs through Adobe's UCS2 CMaps, which are not here.
	return &cidEncoder{twoByteCodes, false}
}

func isIdentityCMap(name string) bool {
	return name == "Identity-H" || name == "Identity-V"
}

// A cidEncoder decodes the codes of a Type0 font that has no map to Unicode,
// cut as its CMap's codespace cuts them: each as the character of its own
// value, which is pdf.js's identity map, or else each as U+FFFD.
type cidEncoder struct {
	codes    *cmap // read for its codespace alone
	identity bool
}

func (e *cidEncoder) Decode(raw string) string {
	return string(e.appendRunes(nil, raw, math.MaxInt))
}

func (e *cidEncoder) appendRunes(r []rune, raw string, limit int) []rune {
	for len(raw) > 0 && len(r) < limit {
		n := e.codes.codeLen(raw)
		c := noRune
		if v := rune(beUint(raw[:n])); e.identity && n > 0 && utf8.ValidRune(v) {
			c = v
		}
		r = append(r, c)
		raw = raw[max(1, n):]
	}
	return r
}

// twoByteCodes is the codespace of Identity-H and Identity-V.
var twoByteCodes = &cmap{space: [4][]byteRange{1: {{"\x00\x00", "\xff\xff"}}}}

// embeddedCodes returns the cmap of v, a Type0 font's embedded CMap stream,
// for its codespace, or twoByteCodes if it fails to read or gives none.
func embeddedCodes(v Value) *cmap {
	var m *cmap
	orSkip(func() { m = v.r.streamCmap(v) })
	if m == nil || len(m.space[0])+len(m.space[1])+len(m.space[2])+len(m.space[3]) == 0 {
		return twoByteCodes
	}
	return m
}

// simpleEncoding decodes a simple font's codes in the order of PDF 32000
// 9.10.2: its ToUnicode cmap, then its encoding with /Differences over it.
// Either failing to read leaves the other to decode.
func (f Font) simpleEncoding() TextEncoding {
	var enc *byteEncoder
	orSkip(func() { enc = f.encodingTable() })
	if enc == nil {
		orSkip(func() { enc = &byteEncoder{table: f.defaultEncoding(false)} })
	}
	if enc == nil {
		enc = &byteEncoder{table: &pdfDocEncoding}
	}
	var m *cmap
	orSkip(func() {
		if toUnicode := f.V.Key("ToUnicode"); toUnicode.Kind() == Stream {
			m = toUnicode.r.streamCmap(toUnicode)
		}
	})
	if m == nil {
		return enc
	}
	return &simpleEncoder{m, enc}
}

// encodingTable returns a simple font's /Encoding with /Differences applied
// over it.
func (f Font) encodingTable() *byteEncoder {
	enc := f.V.Key("Encoding")
	base := enc
	if enc.Kind() == Dict {
		base = enc.Key("BaseEncoding")
	}
	diffs := enc.Key("Differences")
	var table *[256]rune
	named := true
	switch base.Name() {
	case "WinAnsiEncoding":
		table = &winAnsiEncoding
	case "MacRomanEncoding":
		table = &macRomanEncoding
	default:
		table, named = f.defaultEncoding(diffs.Len() > 0), false
	}
	if diffs.Kind() == Array {
		return differences(diffs, table, named)
	}
	return &byteEncoder{table: table}
}

// orSkip calls read, recovering a panic from malformed input. A runtime
// error, which is a bug, and an error that refuses the file are raised again.
func orSkip(read func()) {
	defer func() {
		if e := recover(); e != nil {
			if _, ok := e.(runtime.Error); ok {
				panic(e)
			}
			if err, ok := e.(error); ok && refuses(err) {
				panic(e)
			}
		}
	}()
	read()
}

// Font descriptor flags, PDF 32000 table 123.
const (
	fontSymbolic    = 1 << 2
	fontNonsymbolic = 1 << 5
)

// defaultEncoding returns the encoding of a simple font that names none it
// can use: StandardEncoding, or WinAnsi for a TrueType font not flagged
// nonsymbolic, as pdf.js chooses; PDFDocEncoding, the earlier path, for a
// symbolic font and for Symbol and ZapfDingbats.
func (f Font) defaultEncoding(differences bool) *[256]rune {
	flags := f.V.Key("FontDescriptor").Key("Flags").Int64()
	trueType := f.V.Key("Subtype").Name() == "TrueType"
	symbolic := flags&fontSymbolic != 0
	// pdf.js reads a font flagged both ways as nonsymbolic when it has
	// /Differences, which only a nonsymbolic font uses.
	if trueType && symbolic && flags&fontNonsymbolic != 0 && differences {
		symbolic = false
	}
	base := f.V.Key("BaseFont").Name()
	if i := strings.IndexByte(base, '+'); i >= 0 {
		base = base[i+1:]
	}
	switch {
	case symbolic || base == "Symbol" || base == "ZapfDingbats":
		return &pdfDocEncoding
	case trueType && flags&fontNonsymbolic == 0:
		return &winAnsiEncoding
	}
	return &standardEncoding
}

// differences returns base with a /Differences array applied over it. The
// first name given for a code that glyphText reads wins. A code given only
// names it cannot read decodes as pdf.js decodes it (evaluator.js:3336-3402
// and fonts.js:3823), by the first of them: a name that only numbers its
// glyph gives that number as a character, or where the number is the code's
// own and the base encoding is a named one, leaves the base's character;
// any other name gives the code itself, as a font numbering its glyphs by
// character (TeX's a225) means it.
func differences(v Value, base *[256]rune, named bool) *byteEncoder {
	table := *base
	enc := &byteEncoder{table: &table}
	const (
		unnamed = iota
		unread
		read
	)
	var state [256]uint8
	var names [256]string // the first name of each unread code
	var text []rune
	n := -1
	for i := range v.Len() {
		x := v.Index(i)
		switch x.Kind() {
		case Integer:
			n = int(x.Int64())
		case Name:
			if n >= 0 && n < len(table) && state[n] != read {
				name := x.Name()
				text = glyphText(text[:0], name)
				switch {
				case len(text) == 1:
					table[n], state[n] = text[0], read
				case len(text) > 1:
					if enc.ligs == nil {
						enc.ligs = make(map[byte][]rune)
					}
					enc.ligs[byte(n)], state[n] = slices.Clone(text), read
				// pdf.js leaves the base's character under .notdef, which
				// is often a space.
				case state[n] == unnamed && name != ".notdef":
					names[n], state[n] = name, unread
				}
			}
			n++
		}
	}
	hexC := false
	for n, name := range names {
		hexC = hexC || state[n] == unread && isHexCName(name)
	}
	for n, name := range names {
		if state[n] != unread {
			continue
		}
		code := n
		if num, ok := glyphNumber(name, hexC); ok {
			if num == n && named && base[n] != noRune {
				continue
			}
			code = num
		}
		table[n] = rune(code)
	}
	return enc
}

// glyphNumber returns the number a glyph name gives in place of a name, in
// the forms pdf.js reads, with or without a suffix: Gxx and g00xx in
// hexadecimal, and C or c before two or three digits, in decimal unless
// hexC. Zero and a surrogate are no character, so no number.
func glyphNumber(name string, hexC bool) (int, bool) {
	name, _, _ = strings.Cut(name, ".")
	base := 16
	switch {
	case len(name) == 3 && name[0] == 'G', len(name) == 5 && name[0] == 'g':
	case isCName(name):
		if !hexC {
			base = 10
		}
	default:
		return 0, false
	}
	n, err := strconv.ParseUint(name[1:], base, 16)
	return int(n), err == nil && n > 0 && utf8.ValidRune(rune(n))
}

func isCName(name string) bool {
	return (len(name) == 3 || len(name) == 4) && (name[0] == 'C' || name[0] == 'c')
}

// isHexCName reports whether name is a C name whose digits are hexadecimal
// and not decimal. One such name makes every C name of its font hexadecimal,
// as pdf.js reads them again once it meets one.
func isHexCName(name string) bool {
	name, _, _ = strings.Cut(name, ".")
	if !isCName(name) {
		return false
	}
	_, dec := strconv.ParseUint(name[1:], 10, 16)
	_, hex := strconv.ParseUint(name[1:], 16, 16)
	return dec != nil && hex == nil
}

// maxGlyphName is the longest glyph name read for its parts, the limit PDF
// 32000 annex C puts on a name, so that a ligature's name spells at most 64
// characters.
const maxGlyphName = 127

// glyphText appends the text a glyph name stands for to r, as the Adobe
// Glyph List specification reads it: a listed name's character, or else,
// with any suffix from the first period dropped ("one.oldstyle"), that of
// each part between underscores ("T_h"). A part glyphRune cannot read gives
// nothing.
func glyphText(r []rune, name string) []rune {
	if c := nameToRune[name]; c != 0 {
		return append(r, c)
	}
	if len(name) > maxGlyphName {
		return r
	}
	name, _, _ = strings.Cut(name, ".")
	for name != "" {
		var part string
		part, name, _ = strings.Cut(name, "_")
		if c := glyphRune(part); c != 0 {
			r = append(r, c)
		}
	}
	return r
}

// glyphRune returns the character a glyph name stands for, or 0 for a name
// that gives none: the Adobe Glyph List's, or the code point a uniXXXX or
// uXXXX to uXXXXXX name spells, which pdf.js reads only in upper-case
// hexadecimal and never as a surrogate (getUnicodeForGlyph).
func glyphRune(name string) rune {
	if r := nameToRune[name]; r != 0 {
		return r
	}
	var digits string
	switch {
	case len(name) == 7 && strings.HasPrefix(name, "uni"):
		digits = name[3:]
	case len(name) >= 5 && len(name) <= 7 && name[0] == 'u':
		digits = name[1:]
	default:
		return 0
	}
	var r rune
	for _, c := range []byte(digits) {
		switch {
		case c >= '0' && c <= '9':
			r = r<<4 | rune(c-'0')
		case c >= 'A' && c <= 'F':
			r = r<<4 | rune(c-'A'+10)
		default:
			return 0
		}
	}
	if !utf8.ValidRune(r) {
		return 0
	}
	return r
}

// A TextEncoding represents a mapping between
// font code points and UTF-8 text.
type TextEncoding interface {
	// Decode returns the UTF-8 text corresponding to
	// the sequence of code points in raw.
	Decode(raw string) (text string)
}

// A runeDecoder decodes raw, appending to r until r holds limit runes or
// soon after: one code can decode to many.
type runeDecoder interface {
	appendRunes(r []rune, raw string, limit int) []rune
}

type nopEncoder struct {
}

func (e *nopEncoder) Decode(raw string) (text string) {
	return raw
}

type ucs2Encoder struct{}

func (e *ucs2Encoder) Decode(raw string) (text string) {
	return string(e.appendRunes(nil, raw, math.MaxInt))
}

// appendRunes decodes raw as utf16Decode does, a code unit or surrogate pair
// at a time, so that a pair counts as the one rune it makes.
func (e *ucs2Encoder) appendRunes(r []rune, raw string, limit int) []rune {
	unit := func(i int) rune { return rune(raw[i])<<8 | rune(raw[i+1]) }
	for i := 0; i+1 < len(raw) && len(r) < limit; i += 2 {
		u := unit(i)
		if utf16.IsSurrogate(u) && i+3 < len(raw) {
			if p := utf16.DecodeRune(u, unit(i+2)); p != unicode.ReplacementChar {
				r = append(r, p)
				i += 2
				continue
			}
		}
		if utf16.IsSurrogate(u) {
			u = unicode.ReplacementChar
		}
		r = append(r, u)
	}
	return r
}

// A gbkEncoder decodes the GBK codes of the GBK-EUC-H and GBK-EUC-V CMaps.
// It makes a Decoder per call, since x/text promises no concurrency safety
// for one and an encoder is shared by every goroutine reading the font.
type gbkEncoder struct{}

func (gbkEncoder) Decode(raw string) string {
	// GBK decodes a bad byte as U+FFFD and never fails.
	text, _ := simplifiedchinese.GBK.NewDecoder().String(raw)
	return text
}

func (e gbkEncoder) appendRunes(r []rune, raw string, limit int) []rune {
	// A code is at most two bytes, so the first n codes lie within 2n bytes.
	n := max(0, limit-len(r))
	if n <= len(raw)/2 {
		raw = raw[:2*n]
	}
	text := []rune(e.Decode(raw))
	return append(r, text[:min(len(text), n)]...)
}

// gbkCodeLen returns the length of the GBK code raw starts with: two bytes
// after a lead byte, else one.
func gbkCodeLen(raw string) int {
	if c := raw[0]; c >= 0x81 && c <= 0xfe {
		return min(2, len(raw))
	}
	return 1
}

type byteEncoder struct {
	table *[256]rune
	// ligs holds the text of the codes whose glyph name spells several
	// characters, which table has no room for; most fonts have none.
	ligs map[byte][]rune
}

func (e *byteEncoder) Decode(raw string) (text string) {
	return string(e.appendRunes(make([]rune, 0, len(raw)), raw, math.MaxInt))
}

func (e *byteEncoder) appendRunes(r []rune, raw string, limit int) []rune {
	for i := 0; i < len(raw) && len(r) < limit; i++ {
		r = e.appendCode(r, raw[i])
	}
	return r
}

func (e *byteEncoder) appendCode(r []rune, c byte) []rune {
	if e.ligs != nil {
		if text, ok := e.ligs[c]; ok {
			return append(r, text...)
		}
	}
	return append(r, e.table[c])
}

// A simpleEncoder decodes a simple font's codes, one byte each: a code its
// ToUnicode cmap maps takes the cmap's text, any other its encoding's.
type simpleEncoder struct {
	cmap *cmap
	enc  *byteEncoder
}

func (e *simpleEncoder) Decode(raw string) string {
	return string(e.appendRunes(nil, raw, math.MaxInt))
}

func (e *simpleEncoder) appendRunes(r []rune, raw string, limit int) []rune {
	for i := 0; i < len(raw) && len(r) < limit; i++ {
		// Producers give simple fonts two-byte codespaces too, so a code is
		// also looked up zero-padded, as pdf.js reads every entry by value.
		var ok bool
		if r, ok = e.cmap.find(r, raw[i:i+1]); !ok {
			if r, ok = e.cmap.find(r, "\x00"+raw[i:i+1]); !ok {
				r = e.enc.appendCode(r, raw[i])
			}
		}
	}
	return r
}

type byteRange struct {
	low  string
	high string
}

type bfrange struct {
	lo  string
	hi  string
	dst Value
	// reach indexes the range of this width, at or before this one, whose
	// hi is greatest, so a code past a range nested in it is still found.
	reach int
}

type cmap struct {
	space   [4][]byteRange    // codespace ranges by width, sorted and disjoint
	bfrange []bfrange         // sorted by width, then lo
	bfchar  map[string]string // the first destination given for a code
}

func (m *cmap) Decode(raw string) (text string) {
	return string(m.appendRunes(nil, raw, math.MaxInt))
}

func (m *cmap) appendRunes(r []rune, raw string, limit int) []rune {
	for len(raw) > 0 && len(r) < limit {
		n := m.codeLen(raw)
		if n == 0 {
			if DebugOn {
				println("no code space found")
			}
			r = append(r, noRune)
			raw = raw[1:]
			continue
		}
		var ok bool
		if r, ok = m.find(r, raw[:n]); !ok {
			r = append(r, noRune)
		}
		raw = raw[n:]
	}
	return r
}

// mapsAny reports whether m maps any code; pdf.js reads a ToUnicode that maps
// none as absent (evaluator.js:3428).
func (m *cmap) mapsAny() bool {
	return m != nil && len(m.bfchar)+len(m.bfrange) > 0
}

// codeLen returns the length of the code raw starts with, or 0 if no
// codespace range holds it.
func (m *cmap) codeLen(raw string) int {
	for n := 1; n <= 4 && n <= len(raw); n++ {
		code, space := raw[:n], m.space[n-1]
		i := sort.Search(len(space), func(i int) bool { return space[i].high >= code })
		if i < len(space) && space[i].low <= code {
			return n
		}
	}
	return 0
}

// find appends the text code maps to to r, reporting false if the cmap maps
// it to no usable text.
func (m *cmap) find(r []rune, code string) ([]rune, bool) {
	if repl, ok := m.bfchar[code]; ok {
		return appendDst(r, repl), true
	}
	bfrange := m.findRange(code)
	if bfrange == nil {
		return r, false
	}
	if bfrange.dst.Kind() == String {
		s := bfrange.dst.RawString()
		if bfrange.lo != code { // value isn't at the beginning of the range so scale result
			s = addOffset(s, beUint(code)-beUint(bfrange.lo))
		}
		return appendDst(r, s), true
	}
	if bfrange.dst.Kind() == Array {
		n := code[len(code)-1] - bfrange.lo[len(bfrange.lo)-1]
		v := bfrange.dst.Index(int(n))
		if v.Kind() == String && len(v.RawString()) <= maxCmapDst {
			return appendDst(r, v.RawString()), true
		}
		if DebugOn {
			fmt.Printf("array %v\n", bfrange.dst)
		}
	} else if DebugOn {
		fmt.Printf("unknown dst %v\n", bfrange.dst)
	}
	return r, false
}

// appendDst appends the text of ToUnicode destination dst to r. One of odd
// length has lost a leading zero byte, which pdf.js puts back.
func appendDst(r []rune, dst string) []rune {
	if len(dst)%2 != 0 {
		dst = "\x00" + dst
	}
	return append(r, []rune(utf16Decode(dst))...)
}

// findRange returns the bfrange holding code, or nil. Where ranges overlap,
// the one starting nearest below code is preferred.
func (m *cmap) findRange(code string) *bfrange {
	rs := m.bfrange
	i := sort.Search(len(rs), func(i int) bool {
		return len(rs[i].lo) > len(code) || len(rs[i].lo) == len(code) && rs[i].lo > code
	}) - 1
	if i < 0 || len(rs[i].lo) != len(code) {
		return nil
	}
	if r := &rs[i]; code <= r.hi {
		return r
	}
	if r := &rs[rs[i].reach]; code <= r.hi {
		return r
	}
	return nil
}

// index sorts the codespace ranges and bfranges for lookup.
func (m *cmap) index() {
	for w, space := range m.space {
		slices.SortFunc(space, func(a, b byteRange) int { return strings.Compare(a.low, b.low) })
		merged := space[:0]
		for _, r := range space {
			if r.low > r.high {
				continue
			}
			if k := len(merged) - 1; k >= 0 && r.low <= merged[k].high {
				merged[k].high = max(merged[k].high, r.high)
				continue
			}
			merged = append(merged, r)
		}
		m.space[w] = merged
	}
	slices.SortStableFunc(m.bfrange, func(a, b bfrange) int {
		return cmp.Or(cmp.Compare(len(a.lo), len(b.lo)), strings.Compare(a.lo, b.lo))
	})
	for i := range m.bfrange {
		r := &m.bfrange[i]
		r.reach = i
		if i > 0 && len(m.bfrange[i-1].lo) == len(r.lo) {
			if prev := m.bfrange[i-1].reach; m.bfrange[prev].hi > r.hi {
				r.reach = prev
			}
		}
	}
}

// operandCount returns how many entries of per operands a block can supply:
// its declared count, or fewer when the stack holds fewer. Generators
// miscount these blocks often enough that discarding the block, let alone the
// whole cmap, would turn readable text into raw codes.
func operandCount(stk *Stack, n, per int) int {
	if have := stk.Len() / per; n > have {
		n = have
	}
	return n
}

// readCmap reads and parses a cmap stream, most often a font's ToUnicode. The
// stream is read here, outside the recovery in parseCmap: one that cannot be
// read at all, for an unsupported filter or corrupt data, is reported the way
// any other unreadable stream is, so that a Type0 font, which has no other map
// to Unicode, fails rather than silently decode text with no cmap.
func readCmap(toUnicode Value) *cmap {
	data, err := io.ReadAll(newLimitedReader(toUnicode.Reader(), maxInterpretBytes))
	if err != nil {
		panic(fmt.Errorf("reading cmap: %w", err))
	}
	return parseCmap(memoryStream(data))
}

// streamCmap returns the cmap in stream v, a font's ToUnicode or embedded
// CMap, parsed once per Reader however many fonts and pages share it.
func (r *Reader) streamCmap(v Value) *cmap {
	load := func() *cmap { return readCmap(v) }
	ptr := v.data.(stream).ptr
	if ptr == (objptr{}) {
		return load()
	}
	return cacheEntry(r.cache, &r.cache.cmaps, ptr).get(load)
}

// memoryStream returns an unfiltered stream Value holding data.
func memoryStream(data []byte) Value {
	r := &Reader{f: bytes.NewReader(data), end: int64(len(data))}
	return Value{r: r, data: stream{dict{name("Length"): int64(len(data))}, objptr{}, 0}}
}

func parseCmap(toUnicode Value) (result *cmap) {
	// A ToUnicode CMap is arbitrary data from the file, and Interpret reports
	// malformed input by panicking. Treat that as "no usable cmap" so it does
	// not escape into callers that cannot report it.
	defer func() {
		if r := recover(); r != nil {
			result = nil
		}
	}()

	n := -1
	m := cmap{bfchar: make(map[string]string)}
	entries := 0
	keep := func() {
		if entries++; entries > maxCmapEntries {
			panic("cmap has too many entries")
		}
	}
	ok := true
	Interpret(toUnicode, func(stk *Stack, op string) {
		if !ok {
			return
		}
		switch op {
		case "findresource":
			stk.Pop() // category
			stk.Pop() // key
			stk.Push(newDict())
		case "begincmap":
			stk.Push(newDict())
		case "endcmap":
			stk.Pop()
		case "begincodespacerange":
			n = int(stk.Pop().Int64())
		case "endcodespacerange":
			if n < 0 {
				if DebugOn {
					println("missing begincodespacerange")
				}
				ok = false
				return
			}
			n = operandCount(stk, n, 2)
			for i := 0; i < n; i++ {
				hi, lo := stk.Pop().RawString(), stk.Pop().RawString()
				if len(lo) == 0 || len(lo) != len(hi) {
					if DebugOn {
						println("bad codespace range")
					}
					ok = false
					return
				}
				// A codespace range is 1 to 4 bytes wide, and its width
				// indexes m.space directly.
				if len(lo) > len(m.space) {
					if DebugOn {
						println("codespace range too wide")
					}
					ok = false
					return
				}
				keep()
				m.space[len(lo)-1] = append(m.space[len(lo)-1], byteRange{lo, hi})
			}
			n = -1
		case "beginbfchar":
			n = int(stk.Pop().Int64())
		case "endbfchar":
			if n < 0 {
				if DebugOn {
					println("missing beginbfchar")
				}
				ok = false
				return
			}
			n = operandCount(stk, n, 2)
			for i := 0; i < n; i++ {
				dst, orig := stk.Pop(), stk.Pop().RawString()
				// A destination that is not a string maps the code to no
				// text, so it is left for the font's encoding.
				repl := dst.RawString()
				if _, dup := m.bfchar[orig]; !dup && dst.Kind() == String && codeFits(orig) && len(repl) <= maxCmapDst {
					keep()
					m.bfchar[orig] = repl
				}
			}
			n = -1
		case "beginbfrange":
			n = int(stk.Pop().Int64())
		case "endbfrange":
			if n < 0 {
				if DebugOn {
					println("missing beginbfrange")
				}
				ok = false
				return
			}
			n = operandCount(stk, n, 3)
			for i := 0; i < n; i++ {
				dst, srcHi, srcLo := stk.Pop(), stk.Pop().RawString(), stk.Pop().RawString()
				// An array's strings are checked as they are used, since def
				// can share one array among many ranges.
				if codeFits(srcLo) && (dst.Kind() == Array || len(dst.RawString()) <= maxCmapDst) {
					keep()
					m.bfrange = append(m.bfrange, bfrange{lo: srcLo, hi: srcHi, dst: dst})
				}
			}
			n = -1
		case "defineresource":
			stk.Pop().Name() // category
			value := stk.Pop()
			stk.Pop().Name() // key
			stk.Push(value)
		default:
			if DebugOn {
				println("interp\t", op)
			}
		}
	})
	if !ok {
		return nil
	}
	m.index()
	return &m
}

// codeFits reports whether code has a width some code can match.
func codeFits(code string) bool {
	return len(code) >= 1 && len(code) <= 4
}

// cidCodeLen returns the length of the Type0 font code raw starts with:
// as the font's cmap or GBK reads it, or else the two bytes of Identity-H.
func cidCodeLen(enc TextEncoding, raw string) int {
	switch e := enc.(type) {
	case *cmap:
		return max(1, e.codeLen(raw))
	case *cidEncoder:
		return max(1, e.codes.codeLen(raw))
	case gbkEncoder:
		return gbkCodeLen(raw)
	}
	return min(2, len(raw))
}

type matrix [3][3]float64

var ident = matrix{{1, 0, 0}, {0, 1, 0}, {0, 0, 1}}

func (x matrix) mul(y matrix) matrix {
	var z matrix
	for i := 0; i < 3; i++ {
		for j := 0; j < 3; j++ {
			for k := 0; k < 3; k++ {
				z[i][j] += x[i][k] * y[k][j]
			}
		}
	}
	return z
}

// A Text represents a single piece of text drawn on a page.
type Text struct {
	Font     string  // the font used
	FontSize float64 // the font size, in points (1/72 of an inch)
	X        float64 // the X coordinate, in points, increasing left to right
	Y        float64 // the Y coordinate, in points, increasing bottom to top
	W        float64 // the width of the text, in points
	S        string  // the actual UTF-8 text
}

// A Rect represents a rectangle.
type Rect struct {
	Min, Max Point
}

// A Point represents an X, Y pair.
type Point struct {
	X float64
	Y float64
}

// Content describes the basic content on a page: the text and any drawn rectangles.
type Content struct {
	Text []Text
	Rect []Rect
}

type gstate struct {
	enc   TextEncoding // Tf's, so that Q restores it with the font
	Tc    float64
	Tw    float64
	Th    float64
	Tl    float64
	Tf    Font
	Tfs   float64
	Tmode int
	Trise float64
	Tm    matrix
	Tlm   matrix
	Trm   matrix
	CTM   matrix
}

// popArgs pops every value currently on the stack and returns them with the
// bottom of the stack at args[0], matching the operand order expected by PDF
// content-stream operators.
func popArgs(stk *Stack) []Value {
	n := stk.Len()
	args := make([]Value, n)
	for i := n - 1; i >= 0; i-- {
		args[i] = stk.Pop()
	}
	return args
}

// opArity holds the operands each content stream operator takes, as pdf.js's
// opMap has them (evaluator.js:4704-4832), -1 meaning any number. ID takes
// the inline image's dictionary, which pdf.js reads with the image as EI's.
var opArity = map[string]int{
	"w": 1, "J": 1, "j": 1, "M": 1, "d": 2, "ri": 1, "i": 1, "gs": 1, "q": 0, "Q": 0, "cm": 6,
	"m": 2, "l": 2, "c": 6, "v": 4, "y": 4, "h": 0, "re": 4,
	"S": 0, "s": 0, "f": 0, "F": 0, "f*": 0, "B": 0, "B*": 0, "b": 0, "b*": 0, "n": 0, "W": 0, "W*": 0,
	"BT": 0, "ET": 0, "Tc": 1, "Tw": 1, "Tz": 1, "TL": 1, "Tf": 2, "Tr": 1, "Ts": 1,
	"Td": 2, "TD": 2, "Tm": 6, "T*": 0, "Tj": 1, "TJ": 1, "'": 1, `"`: 3, "d0": 2, "d1": 6,
	"CS": 1, "cs": 1, "SC": -1, "SCN": -1, "sc": -1, "scn": -1, "G": 1, "g": 1, "RG": 3, "rg": 3, "K": 4, "k": 4,
	"sh": 1, "BI": 0, "ID": -1, "EI": 0, "Do": 1, "MP": 1, "DP": 2, "BMC": 1, "BDC": 2, "EMC": 0, "BX": 0, "EX": 0,
}

// maxSpareOperands bounds the operands kept for a later operator: none takes
// more than six.
const maxSpareOperands = 6

// spareOperands holds the operands a content stream's operators were given
// past what they take, for a later one that comes up short.
type spareOperands []Value

// operands pops the stack and returns the operands op takes, or false if it
// is short of them. As pdf.js does (evaluator.js:4873-4936), an operator
// given too many takes the last and leaves the rest spare, as in "/F2 /GS2
// gs 5.711 Tf", and one given too few takes back the latest spares, or is
// skipped if there are not enough. A word that is no operator drops its
// operands, where pdf.js keeps them for the next operator.
func (s *spareOperands) operands(stk *Stack, op string) ([]Value, bool) {
	args := popArgs(stk)
	n, known := opArity[op]
	switch {
	case !known:
		return nil, true
	case n < 0:
	case len(args) > n:
		s.keep(args[:len(args)-n])
		args = args[len(args)-n:]
	case len(args) < n:
		need := n - len(args)
		if need > len(*s) {
			*s = (*s)[:0]
			return nil, false
		}
		args = append((*s)[len(*s)-need:len(*s):len(*s)], args...)
		*s = (*s)[:len(*s)-need]
	}
	return args, true
}

// keep adds vs to the spares, the oldest dropped past maxSpareOperands. An
// array or dict is dropped, since its entries, up to maxOperands, would no
// longer count against that cap.
func (s *spareOperands) keep(vs []Value) {
	for _, v := range vs {
		if k := v.Kind(); k == Array || k == Dict {
			continue
		}
		if len(*s) == maxSpareOperands {
			*s = append((*s)[:0], (*s)[1:]...)
		}
		*s = append(*s, v)
	}
}

// recoverTo recovers from a panic raised while parsing PDF content and stores
// it in err, after calling reset to discard any partially built result. It is
// meant to be deferred by methods that use panic-based parse error handling.
func recoverTo(err *error, reset func()) {
	if r := recover(); r != nil {
		reset()
		*err = recoveredError(r)
	}
}

// decodeLimit decodes raw with enc, stopping once the text holds limit
// runes or soon after.
func decodeLimit(enc TextEncoding, raw string, limit int) string {
	return string(appendDecoded(nil, enc, raw, limit))
}

// appendDecoded appends what enc decodes raw to to r, stopping once r holds
// limit runes or soon after.
func appendDecoded(r []rune, enc TextEncoding, raw string, limit int) []rune {
	if d, ok := enc.(runeDecoder); ok {
		return d.appendRunes(r, raw, limit)
	}
	// The other encodings yield at most one rune per byte.
	if n := max(0, limit-len(r)); len(raw) > n {
		raw = raw[:n]
	}
	return append(r, []rune(enc.Decode(raw))...)
}

// An encStack saves and restores the font encoding with q and Q, as the
// graphics state would; a q past maxGstackDepth saves none.
type encStack []TextEncoding

func (s *encStack) save(enc TextEncoding) {
	if len(*s) < maxGstackDepth {
		*s = append(*s, enc)
	}
}

// restore sets *enc to the encoding last saved, if any.
func (s *encStack) restore(enc *TextEncoding) {
	if n := len(*s) - 1; n >= 0 {
		*enc, *s = (*s)[n], (*s)[:n]
	}
}

// decodeText decodes raw font code points with enc and returns UTF-8 text,
// spending its runes from glyphs.
func decodeText(enc TextEncoding, raw string, glyphs *glyphBudget) string {
	var b strings.Builder
	n := 0
	for _, ch := range decodeLimit(enc, raw, glyphs.left()+1) {
		b.WriteRune(ch)
		n++
	}
	glyphs.spend(n)
	return b.String()
}

// contentLimit returns the reader a page's content is read through, which
// fails past the page content limit.
func (p Page) contentLimit() *limitedReader {
	var l Limits
	if p.V.r != nil {
		l = p.V.r.limits
	}
	n := l.orDefaults().PageContent
	return &limitedReader{n: n, max: n, err: LimitError{"PageContent", n}}
}

// GetPlainText returns the page's text without format. A non-nil fonts maps
// the names Tf selects to the fonts to use in place of the page's own.
func (p Page) GetPlainText(fonts map[string]*Font) (result string, err error) {
	defer recoverTo(&err, func() { result = "" })

	// Handle in case the content page is empty
	if p.V.IsNull() || p.V.Key("Contents").Kind() == Null {
		return "", nil
	}
	strm := p.V.Key("Contents")
	var enc TextEncoding = &nopEncoder{}
	var saved encStack

	lookup := (&pageFonts{page: p}).lookup
	if fonts != nil {
		lookup = func(name string) (*Font, bool) {
			f, ok := fonts[name]
			return f, ok
		}
	}

	var textBuilder bytes.Buffer
	showText := func(s string) {
		textBuilder.WriteString(s)
	}
	glyphs := p.glyphBudget()
	showEncodedText := func(s string) {
		textBuilder.WriteString(decodeText(enc, s, &glyphs))
	}

	var spare spareOperands
	interpret(strm, p.contentLimit(), func(stk *Stack, op string) {
		args, ok := spare.operands(stk, op)
		if !ok {
			return
		}

		switch op {
		default:
			// Easier debug
			// fmt.Println("<DEBUG><op>", op, "</op><args>", args, "</args>")
			return
		case "BT": // add a space between text objects
			showText("\n")
		case "q":
			saved.save(enc)
		case "Q":
			saved.restore(&enc)
		case "T*": // move to start of next line
			showText("\n")
		case "Tf": // set text font and size
			if font, ok := lookup(args[0].Name()); ok {
				enc = font.Encoder()
			} else {
				enc = &nopEncoder{}
			}
		case "\"": // set spacing, move to next line, and show text
			args = args[2:]
			fallthrough
		case "'": // move to next line and show text
			fallthrough
		case "Tj": // show text
			showEncodedText(args[0].RawString())
		case "TJ": // show text, allowing individual glyph positioning
			v := args[0]
			for i := 0; i < v.Len(); i++ {
				x := v.Index(i)
				if x.Kind() == String {
					showEncodedText(x.RawString())
				}
			}
		}
	})
	glyphs.done()
	return textBuilder.String(), nil
}

// Column represents the contents of a column
type Column struct {
	Position int64
	Content  TextVertical
}

// Columns is a list of column
type Columns []*Column

// GetTextByColumn returns the page's all text grouped by column
func (p Page) GetTextByColumn() (result Columns, err error) {
	defer recoverTo(&err, func() { result = Columns{} })

	columns := make(map[int64]*Column)
	showText := func(currentX, currentY float64, s string) {
		text := Text{
			S: s,
			X: currentX,
			Y: currentY,
		}

		currentColumn := columns[int64(currentX)]
		if currentColumn == nil {
			currentColumn = &Column{
				Position: int64(currentX),
				Content:  TextVertical{},
			}
			columns[currentColumn.Position] = currentColumn
			result = append(result, currentColumn)
		}

		currentColumn.Content = append(currentColumn.Content, text)
	}

	p.walkTextBlocks(showText)

	for _, column := range result {
		sort.Sort(column.Content)
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].Position < result[j].Position
	})

	return result, err
}

// Row represents the contents of a row
type Row struct {
	Position int64
	Content  TextHorizontal
}

// Rows is a list of rows
type Rows []*Row

// GetTextByRow returns the page's all text grouped by rows
func (p Page) GetTextByRow() (result Rows, err error) {
	defer recoverTo(&err, func() { result = Rows{} })

	rows := make(map[int64]*Row)
	showText := func(currentX, currentY float64, s string) {
		text := Text{
			S: s,
			X: currentX,
			Y: currentY,
		}

		currentRow := rows[int64(currentY)]
		if currentRow == nil {
			currentRow = &Row{
				Position: int64(currentY),
				Content:  TextHorizontal{},
			}
			rows[currentRow.Position] = currentRow
			result = append(result, currentRow)
		}

		currentRow.Content = append(currentRow.Content, text)
	}

	p.walkTextBlocks(showText)

	for _, row := range result {
		sort.Sort(row.Content)
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].Position > result[j].Position
	})

	return result, err
}

func (p Page) walkTextBlocks(emit func(x, y float64, s string)) {
	// Handle in case the content page is empty
	if p.V.IsNull() || p.V.Key("Contents").Kind() == Null {
		return
	}

	strm := p.V.Key("Contents")

	fonts := &pageFonts{page: p}

	var enc TextEncoding = &nopEncoder{}
	var saved encStack
	var currentX, currentY float64
	glyphs := p.glyphBudget()
	// Each Text costs its glyphs, and an empty one, as Td makes, costs one.
	show := func(raw string) {
		s := decodeText(enc, raw, &glyphs)
		if s == "" {
			glyphs.spend(1)
		}
		emit(currentX, currentY, s)
	}
	var spare spareOperands
	interpret(strm, p.contentLimit(), func(stk *Stack, op string) {
		args, ok := spare.operands(stk, op)
		if !ok {
			return
		}

		// if DebugOn {
		// 	fmt.Println(op, "->", args)
		// }

		switch op {
		default:
			return
		case "T*": // move to start of next line
		case "q":
			saved.save(enc)
		case "Q":
			saved.restore(&enc)
		case "Tf": // set text font and size

			if font, ok := fonts.lookup(args[0].Name()); ok {
				enc = font.Encoder()
			} else {
				enc = &nopEncoder{}
			}
		case "\"": // set spacing, move to next line, and show text
			args = args[2:]
			fallthrough
		case "'": // move to next line and show text
			fallthrough
		case "Tj": // show text

			show(args[0].RawString())
		case "TJ": // show text, allowing individual glyph positioning
			v := args[0]
			for i := 0; i < v.Len(); i++ {
				x := v.Index(i)
				if x.Kind() == String {
					show(x.RawString())
				}
			}
		case "Td":
			show("")
		case "Tm":
			currentX = args[4].Float64()
			currentY = args[5].Float64()
		}
	})
	glyphs.done()
}

// Content returns the page's content.
func (p Page) Content() Content {
	// Handle in case the content page is empty
	if p.V.IsNull() || p.V.Key("Contents").Kind() == Null {
		return Content{}
	}
	strm := p.V.Key("Contents")
	fonts := &pageFonts{page: p}

	var g = gstate{
		enc: &nopEncoder{},
		Th:  1,
		CTM: ident,
	}

	var text []Text
	glyphs := p.glyphBudget()
	// glyph shows ch, w0 wide in glyph space, at the text position.
	glyph := func(ch rune, w0 float64) {
		glyphs.spend(1)
		f := g.Tf.BaseFont()
		if i := strings.Index(f, "+"); i >= 0 {
			f = f[i+1:]
		}

		Trm := matrix{{g.Tfs * g.Th, 0, 0}, {0, g.Tfs, 0}, {0, g.Trise, 1}}.mul(g.Tm).mul(g.CTM)
		text = append(text, Text{f, Trm[0][0], Trm[2][0], Trm[2][1], w0 / 1000 * Trm[0][0], string(ch)})
	}
	advance := func(w0, tc float64) {
		tx := w0/1000*g.Tfs + tc
		tx *= g.Th
		g.Tm = matrix{{1, 0, 0}, {0, 1, 0}, {tx, 0, 1}}.mul(g.Tm)
	}
	var runes []rune
	// showText shows s a code at a time: one byte of a simple font, one code
	// of a Type0 font's cmap. A code mapping to several runes splits its width
	// among them.
	showText := func(s string) {
		m := g.Tf.metrics()
		for len(s) > 0 {
			var n int
			var w float64
			if m != nil && m.cid != nil {
				n = cidCodeLen(g.enc, s)
				cid := -1
				if m.identity {
					cid = int(beUint(s[:n]))
				}
				w = m.cid.width(cid)
			} else {
				n, w = 1, g.Tf.Width(int(s[0]))
			}
			runes = appendDecoded(runes[:0], g.enc, s[:n], glyphs.left()+1)
			s = s[n:]
			w /= float64(max(1, len(runes)))
			for i, ch := range runes {
				glyph(ch, w)
				if i < len(runes)-1 {
					advance(w, 0)
				}
			}
			advance(w, g.Tc)
		}
	}

	var rect []Rect
	var gstack []gstate
	var spare spareOperands
	interpret(strm, p.contentLimit(), func(stk *Stack, op string) {
		args, ok := spare.operands(stk, op)
		if !ok {
			return
		}
		switch op {
		default:
			// if DebugOn {
			// 	fmt.Println(op, args)
			// }
			return

		case "cm": // update g.CTM
			var m matrix
			for i := 0; i < 6; i++ {
				m[i/2][i%2] = args[i].Float64()
			}
			m[2][2] = 1
			g.CTM = m.mul(g.CTM)

		case "gs": // set parameters from graphics state resource
			//gs := p.Resources().Key("ExtGState").Key(args[0].Name())
			//font := gs.Key("Font")
			//if font.Kind() == Array && font.Len() == 2 {
			// if DebugOn {
			// 	fmt.Println("FONT", font)
			// }
			//}

		case "f": // fill
		case "g": // setgray
		case "l": // lineto
		case "m": // moveto

		case "cs": // set colorspace non-stroking
		case "scn": // set color non-stroking

		case "re": // append rectangle to path
			x, y, w, h := args[0].Float64(), args[1].Float64(), args[2].Float64(), args[3].Float64()
			glyphs.spend(1)
			rect = append(rect, Rect{Point{x, y}, Point{x + w, y + h}})

		case "q": // save graphics state
			if len(gstack) < maxGstackDepth {
				gstack = append(gstack, g)
			}

		case "Q": // restore graphics state
			n := len(gstack) - 1
			// A content stream may hold more Q than q, in which case there is
			// no saved state to pop.
			if n < 0 {
				break
			}
			g = gstack[n]
			gstack = gstack[:n]

		case "BT": // begin text (reset text matrix and line matrix)
			g.Tm = ident
			g.Tlm = g.Tm

		case "ET": // end text

		case "T*": // move to start of next line
			x := matrix{{1, 0, 0}, {0, 1, 0}, {0, -g.Tl, 1}}
			g.Tlm = x.mul(g.Tlm)
			g.Tm = g.Tlm

		case "Tc": // set character spacing
			g.Tc = args[0].Float64()

		case "TD": // move text position and set leading
			g.Tl = -args[1].Float64()
			fallthrough
		case "Td": // move text position
			tx := args[0].Float64()
			ty := args[1].Float64()
			x := matrix{{1, 0, 0}, {0, 1, 0}, {tx, ty, 1}}
			g.Tlm = x.mul(g.Tlm)
			g.Tm = g.Tlm

		case "Tf": // set text font and size
			f := args[0].Name()
			font, _ := fonts.lookup(f)
			g.enc = font.Encoder()
			g.Tf = *font
			if g.enc == nil {
				if DebugOn {
					println("no cmap for", f)
				}
				g.enc = &nopEncoder{}
			}
			g.Tfs = args[1].Float64()

		case "\"": // set spacing, move to next line, and show text
			g.Tw = args[0].Float64()
			g.Tc = args[1].Float64()
			args = args[2:]
			fallthrough
		case "'": // move to next line and show text
			x := matrix{{1, 0, 0}, {0, 1, 0}, {0, -g.Tl, 1}}
			g.Tlm = x.mul(g.Tlm)
			g.Tm = g.Tlm
			fallthrough
		case "Tj": // show text
			showText(args[0].RawString())

		case "TJ": // show text, allowing individual glyph positioning
			v := args[0]
			for i := 0; i < v.Len(); i++ {
				x := v.Index(i)
				if x.Kind() == String {
					showText(x.RawString())
				} else {
					tx := -x.Float64() / 1000 * g.Tfs * g.Th
					g.Tm = matrix{{1, 0, 0}, {0, 1, 0}, {tx, 0, 1}}.mul(g.Tm)
				}
			}
			glyph('\n', 0)

		case "TL": // set text leading
			g.Tl = args[0].Float64()

		case "Tm": // set text matrix and line matrix
			var m matrix
			for i := 0; i < 6; i++ {
				m[i/2][i%2] = args[i].Float64()
			}
			m[2][2] = 1
			g.Tm = m
			g.Tlm = m

		case "Tr": // set text rendering mode
			g.Tmode = int(args[0].Int64())

		case "Ts": // set text rise
			g.Trise = args[0].Float64()

		case "Tw": // set word spacing
			g.Tw = args[0].Float64()

		case "Tz": // set horizontal text scaling
			g.Th = args[0].Float64() / 100
		}
	})
	glyphs.done()
	return Content{text, rect}
}

// TextVertical implements sort.Interface for sorting
// a slice of Text values in vertical order, top to bottom,
// and then left to right within a line.
type TextVertical []Text

func (x TextVertical) Len() int      { return len(x) }
func (x TextVertical) Swap(i, j int) { x[i], x[j] = x[j], x[i] }
func (x TextVertical) Less(i, j int) bool {
	if x[i].Y != x[j].Y {
		return x[i].Y > x[j].Y
	}
	return x[i].X < x[j].X
}

// TextHorizontal implements sort.Interface for sorting
// a slice of Text values in horizontal order, left to right,
// and then top to bottom within a column.
type TextHorizontal []Text

func (x TextHorizontal) Len() int      { return len(x) }
func (x TextHorizontal) Swap(i, j int) { x[i], x[j] = x[j], x[i] }
func (x TextHorizontal) Less(i, j int) bool {
	if x[i].X != x[j].X {
		return x[i].X < x[j].X
	}
	return x[i].Y > x[j].Y
}

// An Outline is a tree describing the outline (also known as the table of contents)
// of a document.
type Outline struct {
	Title string    // title for this element
	Child []Outline // child elements
}

// Outline returns the document outline.
// The Outline returned is the root of the outline tree and typically has no Title itself.
// That is, the children of the returned root are the top-level entries in the outline.
// A malformed reference somewhere in the tree yields the empty outline, as a
// missing /Outlines does. The tree is cut off past 65,536 items or 128
// levels, and titles past the first 1 MB of them read as empty.
func (r *Reader) Outline() (x Outline) {
	var err error
	defer recoverTo(&err, func() { x = Outline{} })
	// The root is not an item, so it takes no part of maxOutlineNodes.
	w := outlineWalk{budget: maxOutlineNodes + 1, seen: make(map[objptr]bool)}
	return w.build(r.Trailer().Key("Root").Key("Outlines"), 0)
}

// An outlineWalk builds an Outline from a tree whose /First and /Next links
// can both be made cyclic.
type outlineWalk struct {
	// budget is the number of nodes still allowed for the whole tree.
	budget int
	// seen holds the references followed so far. Outline items are indirect
	// objects, so a reference met again is a cycle, and the item it names is
	// already built.
	seen map[objptr]bool
	// titles counts the title bytes read; once past maxOutlineTitleBytes,
	// titles are left empty and not read at all.
	titles int
}

func (w *outlineWalk) build(entry Value, depth int) Outline {
	var x Outline
	if w.budget <= 0 {
		return x
	}
	w.budget--
	if depth > maxOutlineDepth {
		return x
	}
	if w.titles <= maxOutlineTitleBytes {
		title := entry.Key("Title").Text()
		if w.titles += len(title); w.titles <= maxOutlineTitleBytes {
			x.Title = title
		}
	}
	child, ok := w.follow(entry, "First")
	for ok && child.Kind() == Dict {
		if w.budget <= 0 {
			break
		}
		x.Child = append(x.Child, w.build(child, depth+1))
		child, ok = w.follow(child, "Next")
	}
	return x
}

// follow resolves entry's key, reporting false for a reference already
// followed.
func (w *outlineWalk) follow(entry Value, key string) (Value, bool) {
	if d, ok := entry.data.(dict); ok {
		if ref, ok := d[name(key)].(objptr); ok {
			if w.seen[ref] {
				return Value{}, false
			}
			w.seen[ref] = true
		}
	}
	return entry.Key(key), true
}

// beUint reads a big-endian code of up to 4 bytes.
func beUint(s string) uint32 {
	var v uint32
	for i := 0; i < len(s); i++ {
		v = v<<8 | uint32(s[i])
	}
	return v
}

// addOffset adds off to the big-endian value in s, keeping its width and carrying across bytes.
func addOffset(s string, off uint32) string {
	b := []byte(s)
	carry := off
	for i := len(b) - 1; i >= 0 && carry > 0; i-- {
		sum := uint32(b[i]) + carry&0xff
		b[i] = byte(sum)
		carry = carry>>8 + sum>>8
	}
	return string(b)
}
