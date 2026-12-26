package docsanitize

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeCraftedXLSX(t *testing.T, sheetXML string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "crafted.xlsx")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	entries := map[string]string{
		"xl/workbook.xml":            `<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S1" sheetId="1" r:id="rId1"/></sheets></workbook>`,
		"xl/_rels/workbook.xml.rels": `<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Target="worksheets/sheet1.xml"/></Relationships>`,
		"xl/worksheets/sheet1.xml":   sheetXML,
	}
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExtractXLSXRejectsOutOfRangeColumnAndDecompressionBomb(t *testing.T) {
	const smallLimit = 4096

	// Positive control: small valid worksheet extracts cleanly.
	good := writeCraftedXLSX(t, `<?xml version="1.0"?><worksheet><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>ok</t></is></c></row></sheetData></worksheet>`)
	text, _, err := extractXLSX(good, smallLimit)
	if err != nil || !strings.Contains(text, "ok") {
		t.Fatalf("positive control failed: text=%q err=%v", text, err)
	}

	// Negative 1: sparse column beyond XFD (16384) or multi-letter OOM bomb refused.
	for _, ref := range []string{"XFE1", "ZZZZZZ1"} {
		colBomb := writeCraftedXLSX(t, `<?xml version="1.0"?><worksheet><sheetData><row r="1"><c r="`+ref+`" t="inlineStr"><is><t>a</t></is></c></row></sheetData></worksheet>`)
		if _, _, err := extractXLSX(colBomb, smallLimit); err == nil {
			t.Fatalf("expected refusal for out-of-range column reference %s", ref)
		}
	}

	// Negative 2: compressed XML comment bomb exceeding cumulative decompression budget refused.
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0"?><worksheet><sheetData><!--`)
	sb.Write(bytes.Repeat([]byte("A"), 256*1024))
	sb.WriteString(`--><row r="1"><c r="A1" t="inlineStr"><is><t>ok</t></is></c></row></sheetData></worksheet>`)
	zipBomb := writeCraftedXLSX(t, sb.String())
	if _, _, err := extractXLSX(zipBomb, smallLimit); err == nil {
		t.Fatal("expected refusal for worksheet XML exceeding decompression budget")
	}

	// Negative 3: two worksheets each under the cumulative budget individually
	// (20 KiB each vs 32 KiB total budget for limit=4096) MUST fail cumulatively.
	pad := strings.Repeat("B", 20*1024)
	sheetBody := `<?xml version="1.0"?><worksheet><sheetData><!--` + pad + `--><row r="1"><c r="A1" t="inlineStr"><is><t>ok</t></is></c></row></sheetData></worksheet>`
	multiPath := filepath.Join(t.TempDir(), "multi.xlsx")
	mf, err := os.Create(multiPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(mf)
	for name, body := range map[string]string{
		"xl/workbook.xml":            `<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="S1" sheetId="1" r:id="rId1"/><sheet name="S2" sheetId="2" r:id="rId2"/></sheets></workbook>`,
		"xl/_rels/workbook.xml.rels": `<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Target="worksheets/sheet2.xml"/></Relationships>`,
		"xl/worksheets/sheet1.xml":   sheetBody,
		"xl/worksheets/sheet2.xml":   sheetBody,
	} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := mf.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := extractXLSX(multiPath, smallLimit); err == nil {
		t.Fatal("expected cumulative multi-worksheet decompression budget refusal")
	}
}

func TestSanitizeTextStripsTerminalEscapesBidiAndZeroWidthObfuscation(t *testing.T) {
	input := "Note: \x1b]52;c;ZGF0YQ==\x07\x1b[31mhidden\x1b[0m \u202ereversed\u202c\nContact: alice\u200b@example.com\nCard: 4111\x1b[0m 1111 1111 1111\n"
	out, _, warnings := SanitizeText(input, "txt", nil)
	for _, forbidden := range []string{"\x1b", "\x07", "\u200b", "\u202e", "\u202c", "alice", "example.com", "4111"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("sanitized text retained %q:\n%q", forbidden, out)
		}
	}
	if !strings.Contains(out, "[EMAIL_1]") || !strings.Contains(out, "[PAYMENT_CARD_1]") || !strings.Contains(out, "hidden") {
		t.Fatalf("unexpected sanitized output:\n%q", out)
	}
	if len(warnings) < 2 || !strings.Contains(warnings[0], "heuristic") || !strings.Contains(warnings[1], "stripped terminal escape") {
		t.Fatalf("warnings = %#v", warnings)
	}
}

func TestSanitizeJSONStripsEscapedControlsAndZeroWidthObfuscation(t *testing.T) {
	// Test BOTH JSON-escaped (\u200b) and literal Unicode (U+200B) colliding keys
	// and values, plus verify custom dictionary entry "CUSTOM" runs once without
	// corrupting [CUSTOM_1] placeholders.
	cases := map[string]string{
		"escaped_unicode": `{"email":"primary@example.com","em\u200bail":"alice\u200b@example.com","note":"Alert \u001b]52;c;ZGF0YQ==\u0007\u001b[31mhi\u001b[0m \u202eok\u202c","no\u200bte":"Project\u200bFalcon","contact":"bob\u200b@example.com"}`,
		"literal_unicode": "{\"email\":\"primary@example.com\",\"em\u200bail\":\"alice\u200b@example.com\",\"note\":\"Alert \\u001b]52;c;ZGF0YQ==\\u0007\\u001b[31mhi\\u001b[0m \u202eok\u202c\",\"no\u200bte\":\"Project\u200bFalcon\",\"contact\":\"bob\u200b@example.com\"}",
	}
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			out, stats, warnings := SanitizeText(input, "json", []string{"ProjectFalcon"})
			for _, forbidden := range []string{"\x1b", `\u001b`, "\x07", `\u0007`, "\u200b", `\u200b`, "\u202e", `\u202e`, "primary", "alice", "bob", "example.com", "ProjectFalcon"} {
				if strings.Contains(out, forbidden) {
					t.Fatalf("sanitized JSON retained %q:\n%s", forbidden, out)
				}
			}
			for _, want := range []string{
				`"email": "[EMAIL_1]"`,
				`"email_2": "[EMAIL_2]"`,
				`"contact": "[EMAIL_3]"`,
				`"note": "Alert hi ok"`,
				`"note_2": "[CUSTOM_1]"`,
			} {
				if !strings.Contains(out, want) {
					t.Fatalf("sanitized JSON missing %s:\n%s", want, out)
				}
			}
			if stats["custom"].Occurrences != 1 {
				t.Fatalf("custom occurrences = %d, want 1", stats["custom"].Occurrences)
			}
			if len(warnings) < 2 || !strings.Contains(warnings[1], "stripped terminal escape") {
				t.Fatalf("expected control-stripping warning for JSON controls, got %#v", warnings)
			}
		})
	}

	// Single-pass dictionary redaction: a custom entry matching "CUSTOM" MUST NOT
	// re-match its own generated "[CUSTOM_1]" placeholder in JSON mode.
	outCustom, statsCustom, _ := SanitizeText(`{"tag":"CUSTOM"}`, "json", []string{"CUSTOM"})
	if !strings.Contains(outCustom, `"tag": "[CUSTOM_1]"`) || statsCustom["custom"].Occurrences != 1 {
		t.Fatalf("double custom redaction corrupted JSON output: out=%q stats=%+v", outCustom, statsCustom["custom"])
	}
}

func TestSanitizeTSVDataRowCannotClobberSensitiveHeaderColumns(t *testing.T) {
	input := strings.Join([]string{
		"Full name\tDate of birth\tNotes",
		"John Smith\t01.02.1990\tRotated password",
		"Jane Doe\t03.04.1991\tReviewed architecture",
		"",
		"# Sheet: Contacts",
		"Email\tRole",
		"bob@example.com\tEngineer",
	}, "\n")
	out, _, _ := SanitizeText(input, "csv", nil)
	for _, leak := range []string{"John Smith", "01.02.1990", "Jane Doe", "03.04.1991", "bob@example.com"} {
		if strings.Contains(out, leak) {
			t.Fatalf("TSV sanitizer leaked %q:\n%s", leak, out)
		}
	}
	for _, keep := range []string{"Rotated password", "Reviewed architecture", "Engineer"} {
		if !strings.Contains(out, keep) {
			t.Fatalf("TSV sanitizer corrupted non-sensitive prose %q:\n%s", keep, out)
		}
	}
}
