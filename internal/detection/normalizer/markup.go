package normalizer

import "regexp"

// Regex gates are all RE2-safe and bounded.
var (
	// <tag ...> or </tag ...> — at most 200 chars between brackets.
	reTag = regexp.MustCompile(`<[^>]{0,200}>`)
	// [text](url) markdown link → text
	reMdLink = regexp.MustCompile(`\[([^\]]{0,200})\]\(([^)\s]{0,500})\)`)
	// ![alt](url) markdown image → alt
	reMdImg = regexp.MustCompile(`!\[([^\]]{0,200})\]\(([^)\s]{0,500})\)`)
	// **bold**, __bold__, *italic*, _italic_, `code` → content
	reMdEmph = regexp.MustCompile("(\\*\\*|__|\\*|_|`)")
)

func stripMarkup(in []byte, tr *Trace) []byte {
	changed := false
	out := in
	if reTag.Match(out) {
		out = reTag.ReplaceAll(out, []byte(" "))
		changed = true
	}
	if reMdImg.Match(out) {
		out = reMdImg.ReplaceAll(out, []byte("$1"))
		changed = true
	}
	if reMdLink.Match(out) {
		out = reMdLink.ReplaceAll(out, []byte("$1"))
		changed = true
	}
	if reMdEmph.Match(out) {
		out = reMdEmph.ReplaceAll(out, []byte(""))
		changed = true
	}
	if changed {
		tr.Flags |= FlagMarkup
	}
	return out
}
