package names

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"slices"
	"testing"
)

func request(hash [32]byte, offset uint32, length int) []byte {
	r := make([]byte, length)
	copy(r, []byte{1, 1, 11, 12, 13, 14, 15, 16, 17, 18})
	binary.BigEndian.PutUint32(r[10:], offset)
	copy(r[14:], hash[:])
	copy(r[46:], "ignored, whatever it is")
	return r
}

func TestAnswer(t *testing.T) {
	data := bytes.Repeat([]byte{9, 0, 1, 7}, 500) // 2000 bytes
	l, _, err := ParseList(data)
	if err != nil {
		t.Fatal(err)
	}
	empty, _, _ := ParseList(nil)
	other := [32]byte{1}
	for name, c := range map[string]struct {
		list       *List
		hash       [32]byte
		offset     uint32
		length     int
		wantOffset uint32
		want       []byte
	}{
		"unchanged":          {l, l.Hash(), 0, 1100, 0, nil},
		"no list yet":        {l, [32]byte{}, 0, 1100, 0, data[:1050]},
		"other list":         {l, other, 0, 1100, 0, data[:1050]},
		"other list, later":  {l, other, 700, 1100, 0, data[:1050]},
		"all at once":        {l, other, 0, 9000, 0, data},
		"second part":        {l, l.Hash(), 1050, 1100, 1050, data[1050:]},
		"middle":             {l, l.Hash(), 1, 60, 1, data[1:11]},
		"last byte":          {l, l.Hash(), 1999, 1100, 1999, data[1999:]},
		"end":                {l, l.Hash(), 2000, 1100, 2000, nil},
		"behind the end":     {l, l.Hash(), 2001, 1100, 2001, nil},
		"offset 7fffffff":    {l, l.Hash(), 0x7fffffff, 1100, 0x7fffffff, nil},
		"offset 80000000":    {l, l.Hash(), 0x80000000, 1100, 0x80000000, nil},
		"offset ffffffff":    {l, l.Hash(), 0xffffffff, 1100, 0xffffffff, nil},
		"no room":            {l, other, 0, 50, 0, nil},
		"room for one":       {l, other, 0, 51, 0, data[:1]},
		"empty list":         {empty, other, 0, 1100, 0, nil},
		"empty, unchanged":   {empty, empty.Hash(), 0, 1100, 0, nil},
		"empty, with offset": {empty, empty.Hash(), 5, 1100, 5, nil},
	} {
		r := request(c.hash, c.offset, c.length)
		got := Answer(c.list, r)
		hash := c.list.Hash()
		want := slices.Concat([]byte{1, 2}, r[2:10], binary.BigEndian.AppendUint32(nil, c.wantOffset), hash[:],
			binary.BigEndian.AppendUint32(nil, uint32(len(c.list.Bytes()))), c.want)
		if !bytes.Equal(got, want) {
			t.Errorf("%s: %s\nwant %s", name, hex.EncodeToString(got), hex.EncodeToString(want))
		}
		if len(got) > len(r) {
			t.Errorf("%s: the reply is longer than the request", name)
		}
	}

	good := request(other, 0, 1100)
	for name, r := range map[string][]byte{
		"nothing": nil, "49 bytes": good[:49],
		"version 0": append([]byte{0}, good[1:]...), "version 2": append([]byte{2}, good[1:]...),
		"kind 0": append([]byte{1, 0}, good[2:]...), "a reply": append([]byte{1, 2}, good[2:]...),
	} {
		if Answer(l, r) != nil {
			t.Errorf("%s: answered", name)
		}
	}
	if Answer(nil, good) != nil {
		t.Error("answered without a list")
	}
}
