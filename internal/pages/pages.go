// SPDX-FileCopyrightText: 2026 opnsense-api-spec contributors
// SPDX-License-Identifier: BSD-2-Clause

// Package pages reads what OPNsense's web pages call when a change is saved or
// applied. The API code does not say which action makes a change effective; the
// page that offers it does (ADR 0032).
package pages

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/pipiobjo/opnsense-api-spec/internal/php"
)

// Page is one view.
type Page struct {
	File string // below the app directory
	// Names: every API path the page mentions, in the form of Key.
	Names []string
	// Follow: those it calls when something is saved or applied.
	Follow []string
}

var (
	pathRe = regexp.MustCompile("['\"`]/?(api/[A-Za-z0-9_]+/[A-Za-z0-9_]+/[A-Za-z0-9_]+)")
	// a button with an endpoint of its own, as an attribute or handed to the
	// shared one (layout_partials/base_apply_button)
	buttonRe = regexp.MustCompile(`data[-_]endpoint['"]?\s*[=:]\s*["']/?(api/[A-Za-z0-9_]+/[A-Za-z0-9_]+/[A-Za-z0-9_]+)`)
	// code that runs when a form is saved or a button is pressed
	handlerRe = regexp.MustCompile(`(saveFormToEndpoint|\.SimpleActionButton|\.click|\.on)\s*\(`)
	saveRe    = regexp.MustCompile(`saveFormToEndpoint|/(reconfigure|apply)\b`)
	commentRe = regexp.MustCompile(`(?s)<!--.*?-->|\{#.*?#\}|/\*.*?\*/`)
	lineRe    = regexp.MustCompile(`(?m)(^|\s)//[^\n]*$`)
)

// Key is the form in which a path of a page and one of the data are compared: a
// page may write get_item for getItem and q_feeds for qfeeds.
func Key(path string) string {
	return strings.ToLower(strings.ReplaceAll(strings.Trim(path, "/"), "_", ""))
}

// Load reads every view below appDir.
func Load(appDir string) ([]Page, error) {
	var out []Page
	root := filepath.Join(appDir, "views")
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".volt") {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(appDir, p)
		if err != nil {
			return err
		}
		if pg := Parse(string(b)); len(pg.Names) > 0 {
			pg.File = filepath.ToSlash(rel)
			out = append(out, pg)
		}
		return nil
	})
	if os.IsNotExist(err) {
		return nil, nil // sources fetched before the views were
	}
	return out, err
}

// Parse reads one view.
func Parse(src string) Page {
	src = lineRe.ReplaceAllString(commentRe.ReplaceAllString(src, ""), "$1")
	var p Page
	for _, m := range pathRe.FindAllStringSubmatch(src, -1) {
		p.Names = append(p.Names, Key(m[1]))
	}
	for _, m := range buttonRe.FindAllStringSubmatch(src, -1) {
		p.Names, p.Follow = append(p.Names, Key(m[1])), append(p.Follow, Key(m[1]))
	}
	for _, m := range handlerRe.FindAllStringIndex(src, -1) {
		open := m[1] - 1
		end := php.Match(src, open, '(', ')')
		if end < 0 {
			continue
		}
		body := src[open:end]
		// a click on anything: only where it saves or applies
		if h := src[m[0]:m[1]]; (strings.HasPrefix(h, ".click") || strings.HasPrefix(h, ".on")) && !saveRe.MatchString(body) {
			continue
		}
		for _, c := range pathRe.FindAllStringSubmatch(body, -1) {
			p.Follow = append(p.Follow, Key(c[1]))
		}
	}
	for _, l := range []*[]string{&p.Names, &p.Follow} {
		slices.Sort(*l)
		*l = slices.Compact(*l)
	}
	return p
}
