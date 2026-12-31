/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package simplestreams

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const images = `{"datatype":"image-downloads","format":"products:1.0","products":{
"alpine:3.22:amd64:default":{"aliases":"alpine/3.22/default,alpine/3.22","arch":"amd64","os":"Alpine","release":"3.22","requirements":{"secureboot":"false"},"versions":{
 "20261229_13:00":{"items":{"disk.qcow2":{"ftype":"disk-kvm.img","path":"images/a/20261229_13:00/disk.qcow2","sha256":"aa","size":1}}},
 "20261230_13:00":{"items":{"incus.tar.xz":{"ftype":"incus.tar.xz","path":"x","sha256":"cc","size":3},"disk.qcow2":{"ftype":"disk-kvm.img","path":"images/a/20261230_13:00/disk.qcow2","sha256":"bb","size":2}}}}},
"container:1:amd64:default":{"aliases":"container","arch":"amd64","os":"C","release":"1","versions":{"1":{"items":{"root":{"ftype":"squashfs","path":"x","sha256":"dd","size":1}}}}},
"ubuntu:24.04:amd64":{"aliases":"24.04, noble","arch":"amd64","os":"ubuntu","release":"noble","versions":{"testing":{"items":{"disk1":{"ftype":"disk1.img","path":"/no","sha256":"00","size":1}}},"20261213":{"items":{
 "kvm":{"ftype":"disk-kvm.img","path":"/kvm.img","sha256":"ee","size":1},"disk1":{"ftype":"disk1.img","path":"../other/disk1.img","sha256":"ff","size":1}}}}}}}`

func TestImages(t *testing.T) {
	files := map[string]string{"/base/streams/v1/images.json": images}
	index := func(path string) {
		b, _ := json.Marshal(Stream{Index: map[string]StreamIndex{"images": {DataType: "image-downloads", Path: path, Products: []string{"x"}}, "aws": {DataType: "image-ids", Path: "none.json"}}})
		files["/base/streams/v1/index.json"] = string(b)
	}
	index("streams/v1/images.json")
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f, ok := files[r.URL.Path]; ok {
			w.Write([]byte(f))
			return
		}
		http.NotFound(w, r)
	}))
	defer s.Close()
	c := &Client{URL: s.URL + "/base/"}
	l, err := c.Images(context.Background())
	if err != nil || len(l) != 3 {
		t.Fatalf("%v %v", l, err)
	}
	if i := l[0]; i.Version != "20261230_13:00" || i.URL != s.URL+"/base/images/a/20261230_13:00/disk.qcow2" || i.SHA256 != "bb" || !i.UEFI ||
		!i.Match("alpine/3.22") || !i.Match("alpine/3.22/default") || i.Match("alpine") {
		t.Errorf("unexpected image %+v", i)
	}
	if i := l[2]; i.SHA256 != "ff" || i.UEFI || !i.Match("noble") || i.URL != s.URL+"/other/disk1.img" {
		t.Errorf("unexpected image %+v", i)
	}
	for path, e := range map[string]string{"": "without a path", "missing.json": "404", "streams/v1/bad.json": "invalid answer"} {
		index(path)
		files["/base/streams/v1/bad.json"] = "<html>"
		if _, err := c.Images(context.Background()); err == nil || !strings.Contains(err.Error(), e) {
			t.Errorf("%s: unexpected error %v", path, err)
		}
	}
}
