package enroll

import (
	"bytes"
	"encoding/hex"
	"slices"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/tigrino/bok/internal/codec"
)

// The vectors come from section 17.2 of doc/DESIGN.md. Like those of a reply, they were computed with
// a program that shares no code with this package. Keys, CA and certificate are the same.
const (
	vectorUpdateOne = `
		626f6b757064310a8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f6b344980
		8d707494dcbe65c4b2534df3fbc4158c91d38611b58038021d1bd8a7c03a835d675dd574ed7789310b3d2e76
		81f3790b466c773b1521fecf36577958371ea52ff37c0cc0a9cac47713f52cacf0a09d737b6d7ecb9d915357
		bd6e34ff84d910e0c7858d1c44cd78589b12dfc4ccd75762879dd3231b21cac42c2ae0bef215b8d7ece942cc
		d15fc2815ec6074f7f99c1f36f7d6989dae8008874e441daa4c7fedb73086704c508480225b5eef3c8103603
		002a7b8fbaa415ec5e192f892d9d44524151f0e66b59f0e6b4b8d71e7647b90b88a29ad730608f4d76b84e5f
		88b111e5a737add452c19fd7afe7f9f50b39e91fc4ecf6a405e8146bbc969ecac3767c606fa2c3d1354df9af
		b1ce6dd29da29dd952bde5aff865579e03d4ef78cd495056816793fc4f736b0196ec2799066f3e73ba505597
		603ea0507a3b20e799f15c346015836743bbb1e0b21c7ee05b92490edd34e980f6940bfc687a665026b55aa7
		48ab0b20e682c3a436d035c97957ba0d03014b1990dd87383dd8982b92bffa12661bd7d62d5ec5b78a5b7394
		66dd511c82391926cfb3989d60770624e8bf6724ab6ec2b8735086a2974c9c857f23f99ce0d927bc4067744f
		c4bffd12b8e8eab1452fe4bb349dbe53e8f4029e7d3eb721cff0fc8069b34942ed124387eeea0e60a66c3491
		ee21f68df64238d0d0738a83317f91de500bedfa8320473b67eb854c8bb5169c0f2703bfa6e0ef388595141c
		be073438f17f53360c09`
	vectorUpdateTwo = `
		626f6b757064310a8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f6b344981
		8d707494dcbe65c4b2534df3fbc4158c91d38611b58038021d1bd8a7c03a835d675dd574ed7789310b3d2e76
		81f3790b466c773b1521fecf36577958371ea52fa3069d6ca0d0229596d1b1d155ac7d9d6661929b4c5fc1b9
		a37bf2a7511b75db7f2d3006f3bbd2322eae5f0d4305a2db8a318858fc7b4d9dc5003c86b711d14c8305f0e1
		2709217170df9c1e7ec8ce70954c77c78552c97c67a0779742bde7ae89f724af315e16cfb74f2cd701714096
		0714585ee5ea545e35289fafc0ee16849ff746fb571fe7febfdfcc2d0939190ead8d15f54d39c42c4e4c7bca
		9cd108175ba081b5cbb6566580eb06b432fb4446811538aed635b07e3d47d5d01fbb2945541d26c9dd6e4548
		7509f0e72f958632b1b8ef10264745a7e27eb8b71c869175ff4609cbb96e85a5924c2e079c0e99e7e7bbd169
		2b1fb278f24593ba77a37b4a6eef514f4c0fabff8f5bd0ae28eeb46702774e179e78c3dc4a80d4e1082918c4
		e6b7893c11fb9d1b488d1997faae0e9b3fad129a56d6eec664e921e3f42d7ca031726ccb31fdf23896e92e5b
		52c991699cc92d49da4ab164e4e9d162ee064dc389e0338245a7f39e81949030214c01996c70dcaa0bc7c8ef
		cd880711b7d836a17774ad76fb38f03702576ddbca91502ba9fe438cbb88a1acb94fd2f290f7e9469542cf6a
		c7eb70ebdc15d1b63519e8c41205c0199d0804cce60c5ef5e6292e3b004297ecfe00ed14cf7236aff01a5a99
		f38c549b332e5aa447b77dc7c44c5daf33501ebe0f112be4e80eef2d9f2d7512fe4d0ddf2314dcd4d84b107d
		c62f5202ecb0cb0af2d68d6d1c53855e2b58457ae77ce6eb8bf5ff38082e90197950d056c992135dfd7b44b5
		6372f6d9decb84540131cf74a37d860b8560bec5de7efa6495c7493da96a444fc1fb3f800f1cd1c5464dc173
		10e4545f598625a2a6b24157939f1e9a4ff8bd3055e089a3284ad177e004a6d7030f58e44235fd0c800d`
	vectorUpdateContent = `
		8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f6b34498102020085308182a0
		1c800b6578616d706c652d6e65748401ff85046955b90086047c245f0082202543b92ff1095511476adc8369
		db6ddc933665a11978dda1404ee1066ca9559d8340a62f60624c87ea5340a03a817ada5dc9b83dc41ac21cce
		9b182e1f49760eaa03205d7c323f489ab1322db063d06788c6277cd1c5397eb74ecbd4588e6adbe804020081
		307fa01980086e6578742d6e65748401ff85046955b90086047c245f008220dde3bccec7f3a66a1115f45d72
		0f4dc135c3ae7c4e22dca38fdb1efd6a495ff88340ffee8a880fe9b6e6293d92961ccb67d27be148253964fd
		4248d40fa1e3c0df74ef3c3e8a9380fcb2f6df487f46c120f6bb17228b3ef48e24e8114b20ef98df000200b1
		3081aea048800570686f6e65a10704050a141e0718a3080c0670686f6e657385046955b90086047c245eff87
		208d707494dcbe65c4b2534df3fbc4158c91d38611b58038021d1bd8a7c03a835d82208f40c5adb68f25624a
		e5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f8340eab07a3c6d66d60dcbb9ffe97e2efd2d92f914
		50cae0801864f652cf031dc30aa1b2eada44cd16d7f984dc15aa167bab688ee6014932d1a3a13ee61c671e05
		0102808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9
		aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf626f6b3a207b7d0a`
	vectorNextCA = `
		307fa01980086e6578742d6e65748401ff85046955b90086047c245f008220dde3bccec7f3a66a1115f45d72
		0f4dc135c3ae7c4e22dca38fdb1efd6a495ff88340ffee8a880fe9b6e6293d92961ccb67d27be148253964fd
		4248d40fa1e3c0df74ef3c3e8a9380fcb2f6df487f46c120f6bb17228b3ef48e24e8114b20ef98df00`
	vectorDigestOne = "86d6decbecf2543b7a7675c73e3c58ab1905fb390082c33182e8ed908d27373f"
	vectorDigestTwo = "7ef152c1f2644ad6a5c1d062aabe16061ba84aaa5ed245650bbac2133b22ffbd"
	vectorNextKey   = "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
)

// vectorUpdate returns the content of the first or the second package.
func vectorUpdate(tb testing.TB, second bool) *Reply {
	tb.Helper()
	p := vectorReplyContent(tb)
	if second {
		next := parseCertificate(cert.Version2, fromHex(tb, vectorNextCA))
		if next == nil {
			tb.Fatal("the second CA certificate was refused")
		}
		p.Created = p.Created.Add(time.Second)
		p.CAs = append(p.CAs, next)
		p.NetworkKeys = append(p.NetworkKeys, [codec.KeyLen]byte(fromHex(tb, vectorNextKey)))
	}
	return p
}

func vectorNodePEM(tb testing.TB) string {
	return string(cert.MarshalPrivateKeyToPEM(cert.Curve_CURVE25519, fromHex(tb, vectorNodeKey)))
}

func TestVectorUpdate(t *testing.T) {
	for i, text := range []string{vectorUpdateOne, vectorUpdateTwo} {
		want := vectorUpdate(t, i == 1)
		u, err := ReadUpdate(fromHex(t, text))
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(u.Signer[:]) != vectorCAFingerprint || !u.Created.Equal(want.Created) || !bytes.Equal(u.NodeKey[:], want.Cert.PublicKey()) {
			t.Errorf("header %+v", u.UpdateHeader)
		}
		if err := u.Verify(poolWith(t, vectorAuthority(t))); err != nil {
			t.Fatal(err)
		}
		got, err := u.Open(vectorNodePEM(t), want.Cert)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got.NetworkKeys, want.NetworkKeys) || got.Config != want.Config || !got.Created.Equal(want.Created) || !got.Known ||
			got.NodeKey != vectorNodePEM(t) || fingerprint(t, got.Cert) != fingerprint(t, want.Cert) || len(got.CAs) != len(want.CAs) ||
			fingerprint(t, got.Signer) != vectorCAFingerprint || fingerprint(t, got.CAs[i]) != fingerprint(t, want.CAs[i]) {
			t.Errorf("package %d has another content", i+1)
		}
		digest, err := UpdateDigest(want)
		if err != nil || hex.EncodeToString(digest[:]) != []string{vectorDigestOne, vectorDigestTwo}[i] {
			t.Errorf("digest %x, %v", digest, err)
		}
	}
	content, err := updateContent(vectorUpdate(t, true))
	if err != nil || !bytes.Equal(content, fromHex(t, vectorUpdateContent)) {
		t.Errorf("content %x, %v", content, err)
	}
}
