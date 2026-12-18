package main

import (
	"strings"
	"testing"
)

func TestSubscriptionHTML(t *testing.T) {
	b, e := renderDefaultSubscriptionPage(subscriptionPageData{Username: "alice", Status: "active", Strategy: "no_reset", Limit: 1024, Announce: "<script>alert(1)</script>\nHello", Links: []string{"ss://test"}, Apps: []subscriptionApp{{Name: "Example", ImportURL: "example://test"}}})
	if e != nil {
		t.Fatal(e)
	}
	for _, s := range []string{"alice", "1.0 KB", "ss://test", "Example", "<br>Hello"} {
		if !strings.Contains(string(b), s) {
			t.Error(s)
		}
	}
	for _, s := range []string{"<script>alert(1)", "{%", "{{"} {
		if strings.Contains(string(b), s) {
			t.Error(s)
		}
	}
}
func TestCustomSubscriptionHTML(t *testing.T) {
	b, e := renderSubscriptionHTML("<p>{{ user.username }}</p>", subscriptionPageData{Username: "<sample>"})
	if e != nil || string(b) != "<p>&lt;sample&gt;</p>" {
		t.Fatal(string(b), e)
	}
	if _, e = renderSubscriptionHTML("{{.Username}}", subscriptionPageData{}); e == nil {
		t.Fatal("unexpected template action")
	}
	if _, e = subscriptionTemplateSource("../index.html"); e == nil {
		t.Fatal("invalid path")
	}
}
