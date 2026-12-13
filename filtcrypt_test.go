package pdf

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rc4"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"testing"
)

// streamPage returns a one-page file whose content stream holds data under
// the stream dictionary entries dict.
func streamPage(dict string, data []byte) []byte {
	return pagePDF("", fmt.Sprintf("<< /Length %d %s >>\nstream\n%s\nendstream", len(data), dict, data))
}

func plainText(t *testing.T, data []byte) (string, error) {
	t.Helper()
	return openPDF(t, data).Page(1).GetPlainText(nil)
}

// TestPredictorDefaultColumns verifies that a predictor with no /Columns
// decodes rows of one byte, the spec's default.
func TestPredictorDefaultColumns(t *testing.T) {
	var rows []byte
	var prev byte
	for _, c := range []byte("BT (Hi) Tj ET") {
		rows = append(rows, 2, c-prev)
		prev = c
	}
	z := deflate(rows)
	got, err := plainText(t, streamPage("/Filter /FlateDecode /DecodeParms << /Predictor 12 >>", z))
	if err != nil || !strings.Contains(got, "Hi") {
		t.Errorf("no /Columns: GetPlainText = %q, %v; want %q", got, err, "Hi")
	}
	if _, err := plainText(t, streamPage("/Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 0 >>", z)); err == nil || !strings.Contains(err.Error(), "Columns") {
		t.Errorf("/Columns 0: got %v, want it reported", err)
	}
}

// TestPredictorNone verifies that /Predictor 1, the default, which means no
// predictor (PDF 32000 table 8), reads the data as it is whatever /Columns
// says; AutoCAD's plot driver writes it out.
func TestPredictorNone(t *testing.T) {
	z := deflate([]byte("BT (Hello) Tj ET"))
	for _, parms := range []string{"<< /Predictor 1 >>", "<< /Predictor 1 /Columns 0 >>", "<< /Predictor 0 >>"} {
		got, err := plainText(t, streamPage("/Filter /FlateDecode /DecodeParms "+parms, z))
		if err != nil || !strings.Contains(got, "Hello") {
			t.Errorf("%s: GetPlainText = %q, %v; want %q", parms, got, err, "Hello")
		}
	}
	if _, err := plainText(t, streamPage("/Filter /FlateDecode /DecodeParms << /Predictor 3 >>", z)); err == nil {
		t.Error("/Predictor 3: got no error")
	}
}

// TestFlateIgnoresAdler32 verifies that complete deflate data reads although
// the Adler-32 trailer after it is wrong or missing, as other readers allow.
func TestFlateIgnoresAdler32(t *testing.T) {
	z := deflate([]byte("BT (Hello) Tj ET"))
	bad := bytes.Clone(z)
	bad[len(bad)-1] ^= 0xff
	for name, data := range map[string][]byte{"bad": bad, "missing": z[:len(z)-4], "short": z[:len(z)-2]} {
		got, err := plainText(t, streamPage("/Filter /FlateDecode", data))
		if err != nil || !strings.Contains(got, "Hello") {
			t.Errorf("%s trailer: GetPlainText = %q, %v; want %q", name, got, err, "Hello")
		}
	}
	if _, err := plainText(t, streamPage("/Filter /FlateDecode", z[:len(z)-6])); err == nil {
		t.Error("truncated deflate data: got no error")
	}
}

// withEncrypt returns data, a file from buildPDF, with encrypt as its
// trailer's /Encrypt entry.
func withEncrypt(data []byte, encrypt string) []byte {
	return bytes.Replace(data, []byte("/Root 1 0 R >>"), []byte("/Root 1 0 R /Encrypt "+encrypt+" /ID [<"+hex.EncodeToString([]byte(testID))+"> <>] >>"), 1)
}

const testID = "0123456789abcdef"

// A cryptSpec describes the Standard security handler encryptedPDF writes,
// for the empty user password. Its derivations are written out from the
// spec rather than shared with the reader, so that a mistake there shows.
type cryptSpec struct {
	V, R, bits int    // AESV2 when V is 4, AESV3 when 5, else RC4
	length     int    // the dictionary's /Length where it is not bits; negative for none
	rc4CF      bool   // with V 4, the V2 (RC4) crypt filter instead of AESV2
	cfLength   string // the crypt filter's /Length, if any
	noMetadata bool   // /EncryptMetadata false, with a metadata stream
	slop       int    // bytes after the content stream's data, in its /Length
	// With V 4: stmF and strF name the stream and string filters, StdCF when
	// empty, and ownCrypt the filter the content stream names in its own
	// /Crypt filter, if any. Under /Identity the data stays in the clear.
	stmF, strF, ownCrypt string
	ownCryptNoName       bool // the content stream's /Crypt filter names none
	// user and owner are the passwords; O holds filler when owner is empty.
	user, owner string
	// attachment is the data of an embedded file stream, object 8, under the
	// /EFF filter eff (none written when empty), reached through the file
	// specification in object 9; attachmentNoType leaves out its /Type.
	eff, attachment  string
	attachmentNoType bool
	// indirect writes /CF, its filter's /CFM, /StmF, and /StrF as indirect
	// references.
	indirect bool
	// unpadded leaves AES data, which must then fill whole blocks, without
	// its PKCS#7 padding.
	unpadded bool
}

// padTest pads or cuts pw to 32 bytes (Algorithm 2, step a).
func padTest(pw string) []byte {
	return append([]byte(pw), passwordPad...)[:32]
}

// ownerEntry computes /O from the owner and user passwords (Algorithm 3).
func (s cryptSpec) ownerEntry() string {
	sum := md5.Sum(padTest(s.owner))
	k := sum[:]
	n := 5
	if s.R >= 3 {
		for range 50 {
			sum = md5.Sum(k)
			k = sum[:]
		}
		n = s.bits / 8
	}
	k = k[:n]
	o := padTest(s.user)
	rounds := 1
	if s.R >= 3 {
		rounds = 20
	}
	for i := range rounds {
		ki := bytes.Clone(k)
		for j := range ki {
			ki[j] ^= byte(i)
		}
		c, _ := rc4.NewCipher(ki)
		c.XORKeyStream(o, o)
	}
	return string(o)
}

// sealed reports whether data under the crypt filter named f is encrypted.
func (s cryptSpec) sealed(f string) bool {
	return s.V < 4 || f != "Identity"
}

func orStdCF(f string) string {
	if f == "" {
		return "StdCF"
	}
	return f
}

// fileKey derives the file key (Algorithm 2).
func (s cryptSpec) fileKey(O string) []byte {
	h := md5.New()
	h.Write(padTest(s.user))
	h.Write([]byte(O))
	h.Write([]byte{0xfc, 0xff, 0xff, 0xff}) // /P -4
	h.Write([]byte(testID))
	if s.noMetadata {
		h.Write([]byte{0xff, 0xff, 0xff, 0xff})
	}
	key := h.Sum(nil)
	n := s.bits / 8
	if s.R >= 3 {
		for range 50 {
			sum := md5.Sum(key[:n])
			key = sum[:]
		}
	}
	return key[:n]
}

// userEntry computes /U (Algorithms 4 and 5).
func (s cryptSpec) userEntry(key []byte) []byte {
	if s.R == 2 {
		u := bytes.Clone(passwordPad)
		c, _ := rc4.NewCipher(key)
		c.XORKeyStream(u, u)
		return u
	}
	sum := md5.Sum(append(bytes.Clone(passwordPad), testID...))
	u := sum[:]
	for i := range 20 {
		k := bytes.Clone(key)
		for j := range k {
			k[j] ^= byte(i)
		}
		c, _ := rc4.NewCipher(k)
		c.XORKeyStream(u, u)
	}
	return append(u, make([]byte, 16)...)
}

// encrypt encrypts data as object id's (Algorithm 1; V 5 takes the file
// key as it is).
func (s cryptSpec) encrypt(key []byte, id int, data []byte) []byte {
	if s.V == 4 && len(key) < 16 {
		// Acrobat's padding, which no specification has (pdf.js issue 19484).
		key = append(bytes.Clone(key), make([]byte, 16-len(key))...)
	}
	h := md5.New()
	h.Write(key)
	h.Write([]byte{byte(id), byte(id >> 8), byte(id >> 16), 0, 0})
	aesCF := s.V == 4 && !s.rc4CF || s.V == 5
	if aesCF {
		h.Write([]byte("sAlT"))
	}
	k := h.Sum(nil)[:min(len(key)+5, 16)]
	if s.V == 5 {
		k = key
	}
	if !aesCF {
		out := make([]byte, len(data))
		c, _ := rc4.NewCipher(k)
		c.XORKeyStream(out, data)
		return out
	}
	if !s.unpadded {
		pad := 16 - len(data)%16
		data = append(bytes.Clone(data), bytes.Repeat([]byte{byte(pad)}, pad)...)
	}
	out := append(bytes.Repeat([]byte{7}, 16), make([]byte, len(data))...)
	b, _ := aes.NewCipher(k)
	cipher.NewCBCEncrypter(b, out[:16]).CryptBlocks(out[16:], data)
	return out
}

// encryptedPDF returns a file encrypted under s whose page shows content and
// whose one outline item is titled title. Page object 3 carries pageExtra as
// it stands.
func encryptedPDF(s cryptSpec, content, title, pageExtra string) []byte {
	O := strings.Repeat("O", 32)
	if s.owner != "" {
		O = s.ownerEntry()
	}
	key := s.fileKey(O)
	stmF, strF := orStdCF(s.stmF), orStdCF(s.strF)
	contentF, contentDict := stmF, ""
	switch {
	case s.ownCryptNoName:
		contentF, contentDict = "Identity", " /Filter /Crypt"
	case s.ownCrypt != "":
		contentF, contentDict = s.ownCrypt, " /Filter /Crypt /DecodeParms << /Name /"+s.ownCrypt+" >>"
	}
	strm := []byte(content)
	if s.sealed(contentF) {
		strm = s.encrypt(key, 4, strm)
	}
	strm = append(strm, strings.Repeat(" ", s.slop)...)
	titleStr := []byte(title)
	if s.sealed(strF) {
		titleStr = s.encrypt(key, 6, titleStr)
	}
	enc := fmt.Sprintf("<< /Filter /Standard /V %d /R %d /O <%x> /U <%x> /P -4", s.V, s.R, O, s.userEntry(key))
	switch {
	case s.length == 0:
		enc += fmt.Sprintf(" /Length %d", s.bits)
	case s.length > 0:
		enc += fmt.Sprintf(" /Length %d", s.length)
	}
	var extra []string
	if s.V == 4 {
		cfLength := ""
		if s.cfLength != "" {
			cfLength = " /Length " + s.cfLength
		}
		cfm := "AESV2"
		if s.rc4CF {
			cfm = "V2"
		}
		cf := fmt.Sprintf("<< /StdCF << /CFM /%s%s >> >>", cfm, cfLength)
		stm, str := "/"+stmF, "/"+strF
		if s.indirect {
			// Objects 10 to 13, after the attachment's.
			cf = fmt.Sprintf("<< /StdCF << /CFM 13 0 R%s >> >>", cfLength)
			extra = append(extra, cf, "/"+stmF, "/"+strF, "/"+cfm)
			cf, stm, str = "10 0 R", "11 0 R", "12 0 R"
		}
		enc += fmt.Sprintf(" /CF %s /StmF %s /StrF %s", cf, stm, str)
		if s.eff != "" {
			enc += " /EFF /" + s.eff
		}
	}
	catalog := "<< /Type /Catalog /Pages 2 0 R /Outlines 5 0 R >>"
	if s.noMetadata {
		enc += " /EncryptMetadata false"
		catalog = "<< /Type /Catalog /Pages 2 0 R /Outlines 5 0 R /Metadata 8 0 R >>"
	}
	objs := []string{
		catalog,
		"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
		"<< /Type /Page /Parent 2 0 R /Contents 4 0 R " + pageExtra + " >>",
		fmt.Sprintf("<< /Length %d%s >>\nstream\n%s\nendstream", len(strm), contentDict, strm),
		"<< /Type /Outlines /First 6 0 R /Last 6 0 R /Count 1 >>",
		fmt.Sprintf("<< /Title <%x> /Parent 5 0 R >>", titleStr),
		enc + " >>",
	}
	switch {
	case s.noMetadata:
		objs = append(objs, "<< /Type /Metadata /Subtype /XML /Length 12 >>\nstream\n<x:xmpmeta/>\nendstream")
	case s.attachment != "" || s.indirect:
		data := []byte(s.attachment)
		effF := s.eff
		if effF == "" {
			effF = stmF
		}
		if s.sealed(effF) {
			data = s.encrypt(key, 8, data)
		}
		typ := "/Type /EmbeddedFile "
		if s.attachmentNoType {
			typ = ""
		}
		objs = append(objs,
			fmt.Sprintf("<< %s/Length %d >>\nstream\n%s\nendstream", typ, len(data), data),
			"<< /Type /Filespec /F (a.txt) /EF << /F 8 0 R >> >>")
	}
	objs = append(objs, extra...)
	return withEncrypt(buildPDF(objs...), "7 0 R")
}

// TestAESStringPadding verifies that an AES-encrypted string loses its
// PKCS#7 padding, a whole block of it when the text fills its last block.
func TestAESStringPadding(t *testing.T) {
	s := cryptSpec{V: 4, R: 4, bits: 128}
	for _, title := range []string{"Chapter One", "Sixteen bytes!!!", ""} {
		data := encryptedPDF(s, "", title, "")
		r := openPDF(t, data)
		if o := r.Outline(); len(o.Child) != 1 || o.Child[0].Title != title {
			t.Errorf("Outline = %q, want one item titled %q", o.Child, title)
		}
	}
}

// TestAESUnpaddedData verifies that AES data written without padding is read
// whole where its last byte only looks like a padding length, in a stream
// and in a string, with and without bytes of /Length past the data.
func TestAESUnpaddedData(t *testing.T) {
	// Each ends in a line feed, a padding length of 10.
	const content, title = "         BT (Hello world) Tj ET\n", "Chapter Sixteen\n"
	for _, slop := range []int{0, 3} {
		data := encryptedPDF(cryptSpec{V: 4, R: 4, bits: 128, unpadded: true, slop: slop}, content, title, "")
		r := openPDF(t, data)
		if got, err := io.ReadAll(r.Page(1).V.Key("Contents").Reader()); err != nil || string(got) != content {
			t.Errorf("%d of slop: content = %q, %v; want %q", slop, got, err, content)
		}
		if o := r.Outline(); len(o.Child) != 1 || o.Child[0].Title != title {
			t.Errorf("%d of slop: Outline = %q, want one item titled %q", slop, o.Child, title)
		}
	}
}

// checkDecrypts verifies that the file encryptedPDF builds from s reads
// back its page text and outline title.
func checkDecrypts(t *testing.T, s cryptSpec) {
	t.Helper()
	data := encryptedPDF(s, "BT (Hello world) Tj ET", "Chapter One", "")
	r := openPDF(t, data)
	if got, err := r.Page(1).GetPlainText(nil); err != nil || !strings.Contains(got, "Hello world") {
		t.Errorf("GetPlainText = %q, %v; want %q", got, err, "Hello world")
	}
	if o := r.Outline(); len(o.Child) != 1 || o.Child[0].Title != "Chapter One" {
		t.Errorf("Outline = %+v, want one item titled %q", o, "Chapter One")
	}
}

// TestV4KeyLength verifies the V4 key length v4KeyBits finds, its zero
// padding, and the lengths refused.
func TestV4KeyLength(t *testing.T) {
	const wrongKey, badLength = "invalid password", "malformed PDF: 256-bit"
	for _, tc := range []struct {
		bits, length int
		cfLength     string
		err          string
	}{
		{40, 0, "5", ""}, // Acrobat's own, pdf.js issue19484_1.pdf
		{48, 0, "6", ""},
		{40, 0, "", ""},
		{40, 0, "16", ""},
		{128, 0, "5", ""},
		{40, -1, "5", ""},
		{40, -1, "40", ""},
		{128, -1, "16", ""},
		{128, -1, "128", ""},
		{128, -1, "", ""},
		{40, 128, "5", wrongKey},
		{128, 40, "", wrongKey},
		{40, -1, "", wrongKey},
		{128, 256, "", badLength},
		{128, -1, "32", badLength},
	} {
		for _, rc4CF := range []bool{true, false} {
			s := cryptSpec{V: 4, R: 4, bits: tc.bits, length: tc.length, cfLength: tc.cfLength, rc4CF: rc4CF}
			t.Run(fmt.Sprintf("%d bits, /Length %d, filter /Length %q, RC4 %v", tc.bits, tc.length, tc.cfLength, rc4CF), func(t *testing.T) {
				if tc.err == "" {
					checkDecrypts(t, s)
				} else if err := openBytes(encryptedPDF(s, "", "", "")); err == nil || !strings.Contains(err.Error(), tc.err) {
					t.Errorf("got %v, want %q", err, tc.err)
				}
			})
		}
	}
}

// TestRC4CryptFilter verifies that a V4 file whose crypt filter is RC4 (V2)
// decrypts; qpdf writes one for 128-bit RC4 with cleartext metadata.
func TestRC4CryptFilter(t *testing.T) {
	checkDecrypts(t, cryptSpec{V: 4, R: 4, bits: 128, rc4CF: true})
	checkDecrypts(t, cryptSpec{V: 4, R: 4, bits: 128, rc4CF: true, noMetadata: true})
}

// TestEncryptMetadataFalse verifies that a file leaving its metadata in the
// clear derives its key accordingly (Algorithm 2, step f) and that its
// metadata stream reads as it stands.
func TestEncryptMetadataFalse(t *testing.T) {
	s := cryptSpec{V: 4, R: 4, bits: 128, noMetadata: true}
	checkDecrypts(t, s)
	data := encryptedPDF(s, "", "", "")
	r := openPDF(t, data)
	if got, err := io.ReadAll(r.Trailer().Key("Root").Key("Metadata").Reader()); string(got) != "<x:xmpmeta/>" {
		t.Errorf("metadata = %q, %v; want it in the clear", got, err)
	}
}

// TestRC4ObjectKeyLength verifies that an object's key keeps the file key's
// length plus five bytes (Algorithm 1): keys under 128 bits read garbage.
func TestRC4ObjectKeyLength(t *testing.T) {
	for _, s := range []cryptSpec{{V: 1, R: 2, bits: 40}, {V: 2, R: 3, bits: 56}, {V: 2, R: 3, bits: 128}} {
		t.Run(fmt.Sprint(s.bits), func(t *testing.T) { checkDecrypts(t, s) })
	}
}

// TestAESShortStrings verifies that an AES string too short to hold an IV
// and a block, or with a partial block at its end, decrypts to what whole
// blocks it has instead of panicking out of Page.
func TestAESShortStrings(t *testing.T) {
	junk := []string{"", "abc", strings.Repeat("a", 16), strings.Repeat("a", 31), strings.Repeat("a", 33)}
	extra := "/Junk ["
	for _, j := range junk {
		extra += fmt.Sprintf("<%x> ", j)
	}
	data := encryptedPDF(cryptSpec{V: 4, R: 4, bits: 128}, "BT (Hello world) Tj ET", "", extra+"]")
	r := openPDF(t, data)
	mustNotCrash(t, func() {
		if got := r.Page(1).V.Key("Junk"); got.Len() != len(junk) || got.Index(3).RawString() != "" || len(got.Index(4).RawString()) > 16 {
			t.Errorf("Junk = %v, want %d strings, the fourth empty and the last at most one block", got, len(junk))
		}
		if got, err := r.Page(1).GetPlainText(nil); err != nil || !strings.Contains(got, "Hello world") {
			t.Errorf("GetPlainText = %q, %v; want %q", got, err, "Hello world")
		}
	})
}

// TestAESStreamEnd verifies that an AES stream loses its padding and ends at
// a partial final block, as /Length running a few bytes past the data has
// it, rather than failing there.
func TestAESStreamEnd(t *testing.T) {
	for _, n := range []int{0, 15, 16, 4000, 4080, 4096, 10000} {
		for _, slop := range []int{0, 3} {
			content := strings.Repeat("x", n)
			data := encryptedPDF(cryptSpec{V: 4, R: 4, bits: 128, slop: slop}, content, "", "")
			r := openPDF(t, data)
			got, err := io.ReadAll(r.Page(1).V.Key("Contents").Reader())
			if err != nil || string(got) != content {
				t.Errorf("%d bytes, %d of slop: read %d bytes, %v; want the %d of content", n, slop, len(got), err, n)
			}
		}
	}
}

// TestStringDecryptionCost verifies that an object's strings share one key
// derivation and cipher, as an object can hold millions of strings.
func TestStringDecryptionCost(t *testing.T) {
	const n = 20000
	for _, s := range []cryptSpec{{V: 2, R: 3, bits: 128}, {V: 4, R: 4, bits: 128}} {
		O := strings.Repeat("O", 32)
		str := fmt.Sprintf("<%x> ", s.encrypt(s.fileKey(O), 3, []byte("abcdefgh")))
		data := encryptedPDF(s, "", "", "/Junk ["+strings.Repeat(str, n)+"]")
		r := openPDF(t, data)
		r.NumPage() // the page-tree walk parses the page too
		var junk Value
		perString := allocated(func() { junk = r.Page(1).V.Key("Junk") }) / n
		if junk.Len() != n || junk.Index(n-1).RawString() != "abcdefgh" {
			t.Fatalf("V%d: Junk holds %d strings, the last %q; want %d of %q", s.V, junk.Len(), junk.Index(n-1).RawString(), n, "abcdefgh")
		}
		if perString > 300 {
			t.Errorf("V%d: allocated %d bytes per string", s.V, perString)
		}
	}
}

// TestCryptFilterRaisesLimit verifies that a crypt filter entry that fails to
// parse reads as missing, and one whose read passes a limit raises it.
func TestCryptFilterRaisesLimit(t *testing.T) {
	r := openPDF(t, pagePDF("", streamObj(helloContent), "<< /CFM /AESV2 >>", "<< /CFM"))
	cf := dict{name("StdCF"): objptr{5, 0}, name("Bad"): objptr{6, 0}}
	if got := r.cryptFilter(cf, "StdCF"); got["CFM"] != name("AESV2") {
		t.Fatalf("StdCF = %v, want its dictionary", got)
	}
	if got := r.cryptFilter(cf, "Bad"); got != nil {
		t.Errorf("an entry that fails to parse = %v, want nil", got)
	}
	r.cache.budget.Store(0)
	mustPanic(t, "budget", func() { r.cryptFilter(cf, "StdCF") })
}
