package enroll

import (
	"bytes"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestFormatVersionInLabels(t *testing.T) {
	for _, label := range []string{requestLabel, replyLabel, requestCheckSalt, caCheckSalt} {
		if !strings.HasSuffix(label, " "+strconv.Itoa(FormatVersion)) {
			t.Errorf("%q does not contain the version of the format", label)
		}
	}
}

func TestDecodeText(t *testing.T) {
	const foreign = "not a reply of Bok"
	for name, c := range map[string]struct {
		text, code, err string
	}{
		"valid":                  {text: "bokrep1:AQID"},
		"white space everywhere": {text: "\t b o\nk\r\nrep\u00a01\u2003:\u2028A\u0085Q\vI\fD \u3000"},
		"empty":                  {code: codeFormat, err: foreign},
		"only the word":          {text: "bokrep", code: codeFormat, err: foreign},
		"no version":             {text: "bokrep:AQID", code: codeFormat, err: foreign},
		"no colon":               {text: "bokrep1AQID", code: codeFormat, err: foreign},
		"another word":           {text: "bokreq1:AQID", code: codeFormat, err: foreign},
		"upper case":             {text: "BOKREP1:AQID", code: codeFormat, err: foreign},
		"text in front":          {text: "x bokrep1:AQID", code: codeFormat, err: foreign},
		"quoted":                 {text: "> bokrep1:AQID", code: codeFormat, err: foreign},
		"byte order mark":        {text: "\ufeffbokrep1:AQID", code: codeFormat, err: foreign},
		"sign in the version":    {text: "bokrep+1:AQID", code: codeFormat, err: foreign},
		"letter in the version":  {text: "bokrep1a:AQID", code: codeFormat, err: foreign},
		"other digits":           {text: "bokrep\u0661:AQID", code: codeFormat, err: foreign},
		"version of 10 digits":   {text: "bokrep1234567890:AQID", code: codeFormat, err: foreign},
		"version of 9 digits":    {text: "bokrep123456789:AQID", code: codeVersion, err: "made for another version of Bok"},
		"version 0":              {text: "bokrep0:AQID", code: codeVersion, err: "made for another version of Bok"},
		"version 2":              {text: "bokrep2:AQID", code: codeVersion, err: "made for another version of Bok"},
		"version 01":             {text: "bokrep01:AQID", code: codeVersion, err: "made for another version of Bok"},
		"version 11, damaged":    {text: "bokrep11:!", code: codeVersion, err: "made for another version of Bok"},
		"padding":                {text: "bokrep1:AQ==", code: codeFormat, err: "damaged"},
		"unused bits":            {text: "bokrep1:AR", code: codeFormat, err: "damaged"},
		"impossible length":      {text: "bokrep1:AQIDA", code: codeFormat, err: "damaged"},
		"standard alphabet":      {text: "bokrep1:AQ+/", code: codeFormat, err: "damaged"},
		"text behind":            {text: "bokrep1:AQID\n\nWFQG-WM6W.", code: codeFormat, err: "damaged"},
		"zero-width space":       {text: "bokrep1:AQ\u200bID", code: codeFormat, err: "damaged"},
		"NUL":                    {text: "bokrep1:AQID\x00", code: codeFormat, err: "damaged"},
		"invalid UTF-8":          {text: "bokrep1:AQID\xff", code: codeFormat, err: "damaged"},
		"longest":                {text: "bokrep1:AQID" + strings.Repeat(" ", 65536-12)},
		"too long":               {text: "bokrep1:AQID" + strings.Repeat(" ", 65536-11), code: codeFormat, err: "longer than 64 KiB"},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := decodeText(wordReply, foreign, c.text)
			if c.code != "" {
				wantError(t, err, c.code, c.err)
				return
			}
			if err != nil || !bytes.Equal(got, []byte{1, 2, 3}) {
				t.Fatalf("%x, %v", got, err)
			}
		})
	}
}

// The limit applies before the text is copied for the first time.
func TestHugeText(t *testing.T) {
	_, state := newPhone(t, "")
	huge := strings.Repeat("A", 10<<20)
	for name, f := range map[string]func() error{
		"request": func() error { _, err := ParseRequest("bokreq1:" + huge); return err },
		"reply":   func() error { _, err := Open(state, "bokrep1:"+huge, ""); return err },
	} {
		var before, after runtime.MemStats
		start := time.Now()
		runtime.ReadMemStats(&before)
		err := f()
		runtime.ReadMemStats(&after)
		wantError(t, err, codeFormat, "longer than 64 KiB")
		// The test itself creates one text of 10 MB.
		if used := after.TotalAlloc - before.TotalAlloc; used > 11<<20 || time.Since(start) > time.Second {
			t.Errorf("%s: %d bytes, %v", name, used, time.Since(start))
		}
	}
}
