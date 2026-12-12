package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/tobischo/gokeepasslib/v3"
)

type entryResolver struct {
	database *gokeepasslib.Database
	groups   map[string]*groupLookup
	children map[*gokeepasslib.Group]map[string]*gokeepasslib.Group
}

type groupLookup struct {
	titles  map[string]entryMatch
	scanned bool
}

type entryMatch struct {
	entry     *gokeepasslib.Entry
	ambiguous bool
}

func (g *groupLookup) match(entries []gokeepasslib.Entry, title string) entryMatch {
	if !g.scanned {
		// Retain only requested titles, even for very large KeePass groups.
		for i := range entries {
			e := &entries[i]
			key := e.GetTitle()
			if prior, wanted := g.titles[key]; wanted {
				g.titles[key] = entryMatch{entry: e, ambiguous: prior.entry != nil}
			}
		}
		g.scanned = true
	}
	return g.titles[title]
}

// For small selections a linear scan costs less than hashing every title.
const minGroupRequests = 8
const minIndexedChildren = 128

func newEntryResolver(database *gokeepasslib.Database, teleports []teleport) entryResolver {
	r := entryResolver{database: database}
	if len(teleports) < minGroupRequests {
		return r
	}
	requests := make(map[string]int)
	for _, tp := range teleports {
		dir, _ := splitEntryPath(strings.Trim(tp.KeePassEntry, "/"))
		requests[dir]++
	}
	r.groups = make(map[string]*groupLookup)
	r.children = make(map[*gokeepasslib.Group]map[string]*gokeepasslib.Group)
	for _, tp := range teleports {
		dir, title := splitEntryPath(strings.Trim(tp.KeePassEntry, "/"))
		if requests[dir] < minGroupRequests {
			continue
		}
		group := r.groups[dir]
		if group == nil {
			group = &groupLookup{titles: make(map[string]entryMatch, requests[dir])}
			r.groups[dir] = group
		}
		group.titles[title] = entryMatch{}
	}
	return r
}

func splitEntryPath(path string) (dir, title string) {
	dir, title, found := strings.CutLast(path, "/")
	if !found {
		return "", path
	}
	return dir, title
}

// childGroup returns the group and whether its name is ambiguous.
// Keep short or single lookups linear. Index wide parents once per batch.
func (r entryResolver) childGroup(parent *gokeepasslib.Group, name string) (*gokeepasslib.Group, bool) {
	if r.children == nil || len(parent.Groups) < minIndexedChildren {
		var match *gokeepasslib.Group
		for i := range parent.Groups {
			if parent.Groups[i].Name != name {
				continue
			}
			if match != nil {
				return nil, true
			}
			match = &parent.Groups[i]
		}
		return match, false
	}

	index := r.children[parent]
	if index == nil {
		index = make(map[string]*gokeepasslib.Group, len(parent.Groups))
		for i := range parent.Groups {
			child := &parent.Groups[i]
			if _, exists := index[child.Name]; exists {
				index[child.Name] = nil
			} else {
				index[child.Name] = child
			}
		}
		r.children[parent] = index
	}
	child, present := index[name]
	return child, present && child == nil
}

func (r entryResolver) findEntry(path string) (*gokeepasslib.Entry, error) {
	path = strings.Trim(path, "/")
	if path == "" {
		return nil, errors.New("KeePass entry path must not be empty")
	}
	database := r.database
	if database == nil || database.Content == nil || database.Content.Root == nil || len(database.Content.Root.Groups) == 0 {
		return nil, errors.New("KeePass database has no root group")
	}

	if strings.Contains(path, "//") {
		return nil, fmt.Errorf("KeePass entry path %q contains an empty component", path)
	}
	group := &database.Content.Root.Groups[0]
	dir, title := splitEntryPath(path)
	for remaining := dir; remaining != ""; {
		var name string
		name, remaining, _ = strings.Cut(remaining, "/")
		next, ambiguous := r.childGroup(group, name)
		if ambiguous {
			return nil, fmt.Errorf("ambiguous KeePass group %q while resolving %q", name, path)
		}
		if next == nil {
			return nil, fmt.Errorf("KeePass group %q not found while resolving %q", name, path)
		}
		group = next
	}

	var match entryMatch
	if lookup := r.groups[dir]; lookup != nil {
		match = lookup.match(group.Entries, title)
	} else {
		for i := range group.Entries {
			e := &group.Entries[i]
			if e.GetTitle() == title {
				if match.entry != nil {
					match.ambiguous = true
					break
				}
				match.entry = e
			}
		}
	}
	if match.ambiguous {
		return nil, fmt.Errorf("ambiguous KeePass entry %q", path)
	}
	if match.entry != nil {
		return match.entry, nil
	}
	return nil, fmt.Errorf("KeePass entry %q not found", path)
}
