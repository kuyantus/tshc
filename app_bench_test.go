package main

import (
	"fmt"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/tobischo/gokeepasslib/v3"
	"github.com/tobischo/gokeepasslib/v3/wrappers"
)

func BenchmarkPrepareLoginJobs(b *testing.B) {
	for _, test := range []struct {
		entries, selected, groups int
	}{
		{10, 1, 1},
		{1000, 10, 1},
		{10000, 100, 1},
		{10000, 100, 100},
	} {
		name := fmt.Sprintf("entries=%d/selected=%d", test.entries, test.selected)
		if test.groups > 1 {
			name += fmt.Sprintf("/groups=%d", test.groups)
		}
		b.Run(name, func(b *testing.B) {
			database := benchmarkDatabase(test.entries)
			root := &database.Content.Root.Groups[0]
			perGroup := test.entries / test.groups
			if test.groups > 1 {
				for i := range test.groups {
					root.Groups = append(root.Groups, gokeepasslib.Group{
						Name: fmt.Sprintf("group-%d", i), Entries: root.Entries[i*perGroup : (i+1)*perGroup],
					})
				}
				root.Entries = nil
			}
			teleports := make([]teleport, test.selected)
			for i := range teleports {
				path := fmt.Sprintf("entry-%d", i)
				if test.groups > 1 {
					group := i % test.groups
					path = fmt.Sprintf("group-%d/entry-%d", group, group*perGroup+i/test.groups)
				}
				teleports[i] = teleport{
					KeePassEntry: path,
					TOTPSource:   totpSourcePrompt,
				}
			}
			b.ReportAllocs()
			for b.Loop() {
				jobs, err := prepareLoginJobs(b.Context(), database, teleports)
				if err != nil {
					b.Fatal(err)
				}
				for i := range jobs {
					jobs[i].clear()
				}
			}
		})
	}
}

func benchmarkDatabase(count int) *gokeepasslib.Database {
	database := gokeepasslib.NewDatabase()
	entries := make([]gokeepasslib.Entry, count)
	for i := range entries {
		entries[i] = gokeepasslib.Entry{Values: []gokeepasslib.ValueData{
			{Key: "Title", Value: gokeepasslib.V{Content: fmt.Sprintf("entry-%d", i)}},
			{Key: "UserName", Value: gokeepasslib.V{Content: "fixture-user"}},
			{Key: "Password", Value: gokeepasslib.V{Content: "fixture-password", Protected: wrappers.NewBoolWrapper(true)}},
		}}
	}
	database.Content.Root.Groups = []gokeepasslib.Group{{Name: "Root", Entries: entries}}
	return database
}

func BenchmarkResolveMissingClient(b *testing.B) {
	items := make([]teleport, 100)
	path := filepath.Join(b.TempDir(), "absent")
	b.ReportAllocs()
	for b.Loop() {
		if _, err := resolveLoginClients(b.Context(), items, path, nil); err == nil {
			b.Fatal("expected error")
		}
	}
}

func BenchmarkPrepareWideTree(b *testing.B) {
	for _, n := range []int{100, 1000, 5000} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			db := benchmarkDatabase(n)
			root := &db.Content.Root.Groups[0]
			root.Groups = make([]gokeepasslib.Group, n)
			items := make([]teleport, n)
			for i := range items {
				name := fmt.Sprintf("group-%d", i)
				root.Groups[i] = gokeepasslib.Group{Name: name, Entries: root.Entries[i : i+1]}
				items[i] = teleport{KeePassEntry: fmt.Sprintf("%s/entry-%d", name, i), TOTPSource: totpSourcePrompt}
			}
			root.Entries = nil
			b.ReportAllocs()
			for b.Loop() {
				jobs, err := prepareLoginJobs(b.Context(), db, items)
				if err != nil {
					b.Fatal(err)
				}
				for i := range jobs {
					jobs[i].clear()
				}
			}
		})
	}
}
