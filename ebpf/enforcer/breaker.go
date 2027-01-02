package enforcer

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/vouch-protocol/vouch/ebpf/rules"
)

// These mirror the breaker constants in ../bpf/enforcer.bpf.c.
const (
	rulePinned = 1 << 5

	labelShift          = 2
	labelPrivateData    = 1 << 0
	labelUntrustedInput = 1 << 1
	labelExfiltration   = 1 << 2
	labelAll            = labelPrivateData | labelUntrustedInput | labelExfiltration

	breakerTripped = 1 << 24

	// maxFileRows is the size of the file rule table (file_rules).
	maxFileRows = 8192
)

// LabelBits turns label names into the breaker's bits. Unknown names are an
// error.
func LabelBits(names []string) (uint32, error) {
	var bits uint32
	for _, n := range names {
		switch n {
		case rules.LabelPrivateData:
			bits |= labelPrivateData
		case rules.LabelUntrustedInput:
			bits |= labelUntrustedInput
		case rules.LabelExfiltration:
			bits |= labelExfiltration
		default:
			return 0, fmt.Errorf("%q is not a breaker label (the labels are private_data, untrusted_input and exfiltration)", n)
		}
	}
	return bits, nil
}

// LabelNames turns the breaker's bits into sorted label names.
func LabelNames(bits uint32) []string {
	out := []string{}
	if bits&labelExfiltration != 0 {
		out = append(out, rules.LabelExfiltration)
	}
	if bits&labelPrivateData != 0 {
		out = append(out, rules.LabelPrivateData)
	}
	if bits&labelUntrustedInput != 0 {
		out = append(out, rules.LabelUntrustedInput)
	}
	return out
}

type netLabelKey struct {
	addr netip.Addr
	port int // 0 for ICMP
	icmp bool
}

// treePlan is what the breaker needs to know about a whole tree before any
// of its rows are written. Labels belong to the tree, not to one level: a
// file pattern or an address that any grant of the chain labels carries
// those labels at every level, so a process high in the tree cannot reach
// an object a lower grant labeled without it counting.
type treePlan struct {
	on      bool
	start   uint32
	digests map[string]bool
	sets    []rules.RuleSet
	// fileLabels maps a file pattern to the labels every grant gives it.
	fileLabels map[string]uint32
	// netLabels maps a bound address, port and kind to the labels every
	// grant gives any host bound to it.
	netLabels map[netLabelKey]uint32
	// bound holds the addresses each host was bound to, once for the tree.
	bound map[string][]netip.Addr
	// warnings are what the start checks found worth telling, without
	// refusing.
	warnings []string
}

// reach tells whether every grant of the chain has a file rule that
// reaches path, and the labels the kernel counts there. It assumes the
// tree's processes all sit in the leaf group, under every planned grant at
// once; Place makes sure of that (checkLeaf).
func (p *treePlan) reach(path string) (bool, uint32) {
	for _, set := range p.sets {
		covered := false
		for _, r := range set.Rules {
			if r.Kind == rules.KindFile && rules.Covers(r.Path, path) {
				covered = true
				break
			}
		}
		if !covered {
			return false, 0
		}
	}
	return true, p.fileLabelsAt(path)
}

// filePaths lists the file rule paths of the whole chain.
func (p *treePlan) filePaths() []string {
	var out []string
	for _, set := range p.sets {
		for _, r := range set.Rules {
			if r.Kind == rules.KindFile {
				out = append(out, r.Path)
			}
		}
	}
	return out
}

// effectiveLabels is what one rule of a grant adds to the tree's view. A
// grant without labels adds none for files, and exfiltration and untrusted_input for
// network rules, as a labeled grant's unlabeled network entries would.
func effectiveLabels(set rules.RuleSet, r rules.Rule) uint32 {
	if set.Breaker {
		bits, _ := LabelBits(r.Labels)
		return bits
	}
	if r.Kind == rules.KindFile {
		return 0
	}
	return labelExfiltration | labelUntrustedInput
}

// PlanTree tells the enforcer the whole grant chain, root first, and the
// breaker's starting labels, before the first AddGroup. It is needed when
// any grant of the chain carries labels: then every level's rows carry the
// labels of the whole chain, host names are looked up once for the whole
// tree, and AddGroup accepts only the rule sets planned here. Without a
// plan, a labeled root plans from itself alone, and a child that would add
// labels is refused.
func (e *Enforcer) PlanTree(sets []rules.RuleSet, start []string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.groups) > 0 || e.plan != nil {
		return errors.New("the tree is already planned or started")
	}
	p, err := e.buildPlan(sets, start, nil)
	if err != nil {
		return err
	}
	e.plan = p
	return nil
}

func (e *Enforcer) buildPlan(sets []rules.RuleSet, start []string, bound map[string][]netip.Addr) (*treePlan, error) {
	p := &treePlan{
		digests:    map[string]bool{},
		sets:       append([]rules.RuleSet(nil), sets...),
		fileLabels: map[string]uint32{},
		netLabels:  map[netLabelKey]uint32{},
		bound:      map[string][]netip.Addr{},
	}
	for _, set := range sets {
		p.digests[set.Digest()] = true
		if set.Breaker {
			p.on = true
		}
	}
	bits, err := LabelBits(start)
	if err != nil {
		return nil, err
	}
	if bits == labelAll {
		return nil, errors.New("the breaker cannot start with all three labels")
	}
	p.start = bits
	for h, a := range bound {
		p.bound[h] = a
	}
	for _, set := range sets {
		if _, err := e.bindInto(set, p.bound); err != nil {
			return nil, err
		}
	}
	if !p.on {
		return p, nil
	}
	for _, set := range sets {
		for _, r := range set.Rules {
			l := effectiveLabels(set, r)
			switch r.Kind {
			case rules.KindFile:
				p.fileLabels[r.Path] |= l
			case rules.KindConnect:
				for _, a := range p.bound[r.Host] {
					p.netLabels[netLabelKey{addr: a, port: r.Port}] |= l
				}
			case rules.KindICMP:
				for _, a := range p.bound[r.Host] {
					p.netLabels[netLabelKey{addr: a, icmp: true}] |= l
				}
			}
		}
	}
	labeledFiles := false
	for path, l := range p.fileLabels {
		if l == 0 {
			continue
		}
		labeledFiles = true
		if err := checkCaseSensitive(path); err != nil {
			return nil, err
		}
		found, err := checkLabeledFolder(path, maxLabeledEntries, "/proc/self/mountinfo", p.reach, p.filePaths())
		if err != nil {
			return nil, err
		}
		p.warnings = append(p.warnings, found.warnings...)
	}
	if labeledFiles && !e.support.Files {
		return nil, fmt.Errorf("%w: the grant labels files for the two-of-three breaker, and file rules need BPF security programs (BPF LSM): %s",
			ErrUnavailable, e.support.FilesReason)
	}
	rows := 0
	for _, set := range sets {
		if r, err := fileEntriesIn(0, set, p); err == nil {
			rows += len(r)
		}
	}
	if rows > maxFileRows {
		return nil, fmt.Errorf("the chain needs %d file rule rows, more than the kernel table's %d; use fewer labeled paths", rows, maxFileRows)
	}
	return p, nil
}

// planFor returns the plan a group is loaded under, making one for a root
// when none was given. A child must be one of the planned rule sets, or add
// nothing to the plan's labels.
func (e *Enforcer) planFor(parent *Group, set rules.RuleSet) error {
	if e.plan == nil {
		p, err := e.buildPlan([]rules.RuleSet{set}, nil, nil)
		if err != nil {
			return err
		}
		e.plan = p
		return nil
	}
	if e.plan.digests[set.Digest()] {
		return nil
	}
	if parent == nil && !e.plan.on && !set.Breaker {
		// A plan with no labels, and a root with none either.
		return nil
	}
	sets := append(append([]rules.RuleSet(nil), e.plan.sets...), set)
	p, err := e.buildPlan(sets, LabelNames(e.plan.start), e.plan.bound)
	if err != nil {
		return err
	}
	if p.on != e.plan.on || !sameLabels(p.fileLabels, e.plan.fileLabels) || !sameNetLabels(p.netLabels, e.plan.netLabels) {
		return errors.New("this rule set adds breaker labels the tree was not planned with; plan the whole chain first (PlanTree)")
	}
	e.plan = p
	return nil
}

func sameLabels(a, b map[string]uint32) bool {
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	for k, v := range b {
		if a[k] != v {
			return false
		}
	}
	return true
}

func sameNetLabels(a, b map[netLabelKey]uint32) bool {
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	for k, v := range b {
		if a[k] != v {
			return false
		}
	}
	return true
}

// fileLabelsAt returns the labels of every planned pattern that covers path.
func (p *treePlan) fileLabelsAt(path string) uint32 {
	if p == nil || !p.on {
		return 0
	}
	var out uint32
	for pattern, l := range p.fileLabels {
		if rules.Covers(pattern, path) {
			out |= l
		}
	}
	return out
}

// netLabelsAt returns the labels the plan gives an address, port and kind.
func (p *treePlan) netLabelsAt(k netLabelKey) uint32 {
	if p == nil || !p.on {
		return 0
	}
	return p.netLabels[k]
}

// labeledPatterns lists the planned file patterns with labels, sorted.
func (p *treePlan) labeledPatterns() []string {
	if p == nil || !p.on {
		return nil
	}
	var out []string
	for pattern, l := range p.fileLabels {
		if l != 0 {
			out = append(out, pattern)
		}
	}
	sort.Strings(out)
	return out
}

// File systems whose names are compared byte for byte, so a labeled path
// has no second spelling. Anything else (overlayfs, NFS, ZFS, FUSE, 9p,
// vfat, exfat, ntfs3, CIFS) is refused for labeled paths.
var caseSensitiveFS = map[int64]string{
	0xEF53:     "ext4",
	0x58465342: "xfs",
	0x9123683E: "btrfs",
	0xF2F52010: "f2fs",
	0xca451a4e: "bcachefs",
	0x01021994: "tmpfs",
	0x858458f6: "ramfs",
}

// fsCasefoldFL is FS_CASEFOLD_FL (include/uapi/linux/fs.h).
const fsCasefoldFL = 0x40000000

// checkCaseSensitive refuses a labeled pattern that goes through a link,
// a labeled file with a second name, and a labeled pattern whose names could be spelled
// another way: its nearest existing folder must be on a file system that
// compares names byte for byte, and no folder from "/" down to it may fold
// case.
func checkCaseSensitive(pattern string) error {
	near := pattern
	for {
		var st unix.Stat_t
		if err := unix.Stat(near, &st); err == nil {
			break
		}
		if near == "/" {
			break
		}
		near = filepath.Dir(near)
	}
	// The kernel matches the path with every link followed, so a pattern
	// written through a link would never match, and its labels would be
	// lost.
	if real, err := filepath.EvalSymlinks(near); err != nil {
		return fmt.Errorf("the labeled path %q: resolving %q: %v", pattern, near, err)
	} else if real != near {
		return fmt.Errorf("the labeled path %q goes through a link: the kernel sees %q; write the label on the real path", pattern, real+strings.TrimPrefix(pattern, near))
	}
	var lst unix.Stat_t
	if near == pattern && unix.Lstat(pattern, &lst) == nil && lst.Mode&unix.S_IFMT == unix.S_IFREG && lst.Nlink > 1 {
		return fmt.Errorf("the labeled file %q has %d names; a second name would carry none of its labels", pattern, lst.Nlink)
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(near, &fs); err != nil {
		return fmt.Errorf("the labeled path %q: reading its file system: %v", pattern, err)
	}
	if _, ok := caseSensitiveFS[int64(fs.Type)]; !ok {
		return fmt.Errorf("the labeled path %q is on a file system (type 0x%x) that may give it another spelling; the breaker takes labels only on ext4, xfs, btrfs, f2fs, bcachefs, tmpfs and ramfs", pattern, fs.Type)
	}
	for dir := near; ; dir = filepath.Dir(dir) {
		if folds(dir) {
			return fmt.Errorf("the labeled path %q lies in %q, a folder that ignores letter case", pattern, dir)
		}
		if dir == "/" {
			return nil
		}
	}
}

// maxLabeledEntries bounds the walk of one labeled folder. A folder with
// more entries is refused, never checked in part.
const maxLabeledEntries = 200000

// reachFunc tells what the planned chain gives a path: whether every
// grant of it has a file rule that reaches the path, and the labels the
// kernel then counts there.
type reachFunc func(path string) (reached bool, labels uint32)

// folderCheck is what one labeled folder's check found that is worth
// telling without refusing.
type folderCheck struct {
	warnings []string
}

// checkLabeledFolder refuses a labeled folder whose data can be reached
// under a path that carries fewer labels:
//   - a file in it with a second name (a hard link). The kernel refuses to
//     open it under the labeled name, but the other name may lie under a
//     row with no labels;
//   - a mount that shows the folder, a part of it, or a folder mounted
//     inside it at a second path the chain reaches with fewer labels.
//
// A link in it that leads outside it is never refused, only named in a
// warning. The kernel judges what is opened through a link by where it
// leads, with that place's own labels, so the link adds no reach: it is
// the same as opening the target by its own name.
//
// Links are not followed during the walk. A folder too big or too
// unreadable to check whole is refused, never checked in part.
func checkLabeledFolder(pattern string, limit int, mountinfo string, reach reachFunc, rulePaths []string) (folderCheck, error) {
	var out folderCheck
	top, err := statxNoFollow(pattern)
	if err != nil {
		if err == unix.ENOENT {
			return out, nil // nothing there yet, and agents make no hard links
		}
		return out, fmt.Errorf("the labeled path %q: %v", pattern, err)
	}
	if top.Mode&unix.S_IFMT != unix.S_IFDIR {
		return out, nil // a labeled file itself is checked by checkCaseSensitive
	}
	if top.Mask&unix.STATX_MNT_ID == 0 {
		return out, fmt.Errorf("the labeled folder %q can't be checked for other mounts: this kernel gives no mount IDs (Linux 5.8 or newer does)", pattern)
	}
	mounts, err := readMounts(mountinfo)
	if err != nil {
		return out, fmt.Errorf("the labeled folder %q can't be checked for other mounts: %v", pattern, err)
	}
	dirfd, err := unix.Open(pattern, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return out, fmt.Errorf("the labeled folder %q: %v", pattern, err)
	}
	defer unix.Close(dirfd)
	checked := map[uint64]bool{}
	checkMount := func(path string, id uint64) error {
		if checked[id] {
			return nil
		}
		checked[id] = true
		return checkOtherMounts(pattern, path, id, mounts, reach, rulePaths)
	}
	if err := checkMount(pattern, top.Mnt_id); err != nil {
		return out, err
	}
	seen := 0
	var seconds, outside []string
	var names uint32
	err = filepath.WalkDir(pattern, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("the labeled folder %q can't be checked whole: %v", pattern, err)
		}
		seen++
		if seen > limit {
			return fmt.Errorf("the labeled folder %q holds more than %d entries, too many to check for files with a second name; label a smaller folder", pattern, limit)
		}
		if d.Type()&fs.ModeSymlink != 0 {
			leaves, err := linkLeaves(dirfd, pattern, path)
			if err != nil {
				return fmt.Errorf("the labeled folder %q can't be checked whole: %v", pattern, err)
			}
			if leaves {
				outside = append(outside, path)
			}
			return nil
		}
		st, err := statxNoFollow(path)
		if err != nil {
			return fmt.Errorf("the labeled folder %q can't be checked whole: %v", pattern, err)
		}
		// A change of mount ID is a mount. A change of device alone is a
		// nested btrfs or bcachefs subvolume, part of the same mount.
		if st.Mnt_id != top.Mnt_id {
			if err := checkMount(path, st.Mnt_id); err != nil {
				return err
			}
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR && st.Nlink > 1 {
			if len(seconds) == 0 {
				names = st.Nlink
			}
			seconds = append(seconds, path)
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	if len(seconds) > 0 {
		return out, fmt.Errorf("the labeled folder %q holds %d file(s) with a second name (a hard link): %s (the first has %d names); their other names would carry none of the labels. %s",
			pattern, len(seconds), somePaths(seconds), names, secondNameFix(pattern, seconds[0]))
	}
	if len(outside) > 0 {
		out.warnings = append(out.warnings, fmt.Sprintf("the labeled folder %q holds %d link(s) that lead, or may lead, outside it: %s. What is opened through them carries the labels of where they lead, not the folder's",
			pattern, len(outside), somePaths(outside)))
	}
	return out, nil
}

// somePaths names up to three paths, quoted, and says how many more.
func somePaths(paths []string) string {
	var b strings.Builder
	for i, p := range paths {
		if i == 3 {
			fmt.Fprintf(&b, " and %d more", len(paths)-3)
			break
		}
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%q", p)
	}
	return b.String()
}

// labelWords names a set of labels for a message.
func labelWords(bits uint32) string {
	if bits == 0 {
		return "no labels"
	}
	return strings.Join(LabelNames(bits), " and ")
}

// lessReach reports a path the chain reaches with fewer labels than its
// counterpart has, when second shows what orig holds: second itself, or
// anything below it that a rule names, or the counterpart of a rule below
// orig.
func lessReach(orig, second string, reach reachFunc, rulePaths []string) (at string, want, got uint32, less bool) {
	candidates := []string{second}
	for _, rp := range rulePaths {
		if rp != second && within(rp, second) {
			candidates = append(candidates, rp)
		}
		if rp != orig && within(rp, orig) {
			candidates = append(candidates, second+strings.TrimPrefix(rp, orig))
		}
	}
	for _, c := range candidates {
		ok, got := reach(c)
		if !ok {
			continue
		}
		_, want := reach(orig + strings.TrimPrefix(c, second))
		if want&^got != 0 {
			return c, want, got, true
		}
	}
	return "", 0, 0, false
}

func statxNoFollow(path string) (unix.Statx_t, error) {
	var st unix.Statx_t
	err := unix.Statx(unix.AT_FDCWD, path, unix.AT_SYMLINK_NOFOLLOW|unix.AT_STATX_SYNC_AS_STAT,
		unix.STATX_TYPE|unix.STATX_MODE|unix.STATX_NLINK|unix.STATX_MNT_ID, &st)
	return st, err
}

// within reports whether path is dir or lies under it.
func within(path, dir string) bool {
	return path == dir || strings.HasPrefix(path, strings.TrimSuffix(dir, "/")+"/")
}

// linkLeaves reports whether a link in the labeled folder leads, or may
// lead, outside it. The link is resolved from a descriptor of the folder
// that may not leave it (RESOLVE_BENEATH): EXDEV or ELOOP means it leads
// out. A link whose text holds ".." counts as leading out even when it
// points to nothing yet, since the parts it names may appear later; an
// absolute link, which RESOLVE_BENEATH always refuses, is followed to see
// whether it points back inside.
func linkLeaves(dirfd int, folder, link string) (bool, error) {
	rel, err := filepath.Rel(folder, link)
	if err != nil {
		return false, err
	}
	text, err := os.Readlink(link)
	if err != nil {
		return false, fmt.Errorf("reading the link %q: %v", link, err)
	}
	if hasDotDot(text) {
		return true, nil
	}
	fd, err := unix.Openat2(dirfd, rel, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS,
	})
	switch err {
	case nil:
		unix.Close(fd)
		return false, nil
	case unix.ENOENT:
		if !filepath.IsAbs(text) {
			return false, nil // points to nothing yet, inside the folder
		}
	case unix.EXDEV, unix.ELOOP:
	default:
		return false, fmt.Errorf("resolving the link %q: %v", link, err)
	}
	if !filepath.IsAbs(text) {
		return true, nil
	}
	to, known, err := resolveOut(link)
	if err != nil {
		return false, err
	}
	return !known || !within(to, folder), nil
}

// hasDotDot reports whether a path names ".." anywhere.
func hasDotDot(path string) bool {
	for _, part := range strings.Split(path, "/") {
		if part == ".." {
			return true
		}
	}
	return false
}

// resolveOut follows a link to where it leads. For a target that doesn't
// exist yet, the part that does is resolved and the rest is added as
// written. Nothing is cleaned before links are followed, so a ".." after a
// link goes up from where the link leads. A missing rest that holds ".."
// can't be known until its parts exist, so then known is false and the
// caller must assume the worst.
func resolveOut(link string) (to string, known bool, err error) {
	if real, err := filepath.EvalSymlinks(link); err == nil {
		return real, true, nil
	}
	to, err = os.Readlink(link)
	if err != nil {
		return "", false, err
	}
	if !filepath.IsAbs(to) {
		to = filepath.Dir(link) + "/" + to
	}
	rest := ""
	for dir := to; ; {
		if real, err := filepath.EvalSymlinks(dir); err == nil {
			if rest == "" {
				return real, true, nil
			}
			if hasDotDot(rest) {
				return "", false, nil
			}
			return real + "/" + rest, true, nil
		}
		i := strings.LastIndex(strings.TrimSuffix(dir, "/"), "/")
		if i <= 0 {
			return "", false, fmt.Errorf("resolving the link %q: nothing of %q exists", link, to)
		}
		name := strings.TrimSuffix(dir, "/")[i+1:]
		if rest == "" {
			rest = name
		} else {
			rest = name + "/" + rest
		}
		dir = dir[:i]
	}
}

// mountLine is one line of /proc/self/mountinfo.
type mountLine struct {
	id           uint64
	dev          string // major:minor of the file system, as mountinfo gives it
	root, target string
}

func readMounts(mountinfo string) ([]mountLine, error) {
	data, err := os.ReadFile(mountinfo)
	if err != nil {
		return nil, err
	}
	var lines []mountLine
	for _, text := range strings.Split(string(data), "\n") {
		f := strings.Fields(text)
		if len(f) == 0 {
			continue
		}
		if len(f) < 5 {
			return nil, fmt.Errorf("a line of %s can't be read", mountinfo)
		}
		id, err := strconv.ParseUint(f[0], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("a line of %s can't be read", mountinfo)
		}
		lines = append(lines, mountLine{id: id, dev: f[2], root: unescapeMount(f[3]), target: unescapeMount(f[4])})
	}
	return lines, nil
}

// checkOtherMounts refuses when another mount of the file system that
// holds path (on mount id) shows it, or a part of it, at a second path the
// chain reaches with fewer labels. The mount is found by its ID alone:
// mountinfo gives the file system's own device, which for a btrfs
// subvolume is not the one stat gives.
func checkOtherMounts(folder, path string, id uint64, mounts []mountLine, reach reachFunc, rulePaths []string) error {
	var own *mountLine
	for i := range mounts {
		if mounts[i].id == id {
			own = &mounts[i]
		}
	}
	if own == nil || !within(path, own.target) {
		return fmt.Errorf("the labeled folder %q can't be checked for other mounts: the mount of %q is not in mountinfo", folder, path)
	}
	rel, err := filepath.Rel(own.target, path)
	if err != nil {
		return fmt.Errorf("the labeled folder %q can't be checked for other mounts: %v", folder, err)
	}
	// Where path lies inside its file system.
	inFS := filepath.Join(own.root, rel)
	for _, m := range mounts {
		if m.id == own.id || m.dev != own.dev {
			continue
		}
		var orig, second string
		switch {
		case within(m.root, inFS): // the mount shows path or a part of it
			sub, _ := filepath.Rel(inFS, m.root)
			orig, second = filepath.Join(path, sub), m.target
		case within(inFS, m.root): // the mount holds path
			sub, _ := filepath.Rel(m.root, inFS)
			orig, second = path, filepath.Join(m.target, sub)
		default:
			continue
		}
		if second == orig {
			continue // the same place, mounted over itself
		}
		if at, want, got, less := lessReach(orig, second, reach, rulePaths); less {
			return fmt.Errorf("the labeled folder %q can also be reached at %q, through another mount of the same file system, and the grant reaches %q with %s where the folder has %s. Label a folder that has no second path, or narrow the grant so it doesn't reach %q. As a last resort, unmount it with: umount %s",
				folder, second, at, labelWords(got), labelWords(want), second, shellQuote(m.target))
		}
	}
	return nil
}

// secondNameFix is the command that gives a file with a second name its
// own copy. A local git clone shares its object files with the clone it
// came from, so there the fix is a repack.
func secondNameFix(folder, path string) string {
	for dir := filepath.Dir(path); strings.HasPrefix(dir, folder); dir = filepath.Dir(dir) {
		if filepath.Base(dir) == ".git" {
			repo := filepath.Dir(dir)
			return fmt.Sprintf("It is in a git clone that shares files with another; give it its own copies with: git -C %s repack -a -d && git -C %s prune-packed", shellQuote(repo), shellQuote(repo))
		}
		if dir == folder || dir == "/" {
			break
		}
	}
	return fmt.Sprintf("Give it its own copy with: cp -p %s %s && mv %s %s",
		shellQuote(path), shellQuote(path+".copy"), shellQuote(path+".copy"), shellQuote(path))
}

// shellQuote writes s so a POSIX shell reads it back unchanged.
func shellQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-+=:,@") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func folds(dir string) bool {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	flags, err := unix.IoctlGetUint32(fd, unix.FS_IOC_GETFLAGS)
	if err != nil {
		return false
	}
	return flags&fsCasefoldFL != 0
}

// bindInto looks up every host of a rule set that bound does not hold yet,
// and adds it there. It returns the set's bindings.
func (e *Enforcer) bindInto(set rules.RuleSet, bound map[string][]netip.Addr) ([]Binding, error) {
	var bindings []Binding
	for _, r := range set.Rules {
		if !isNetKind(r.Kind) {
			continue
		}
		addrs, ok := bound[r.Host]
		if !ok {
			if a, err := netip.ParseAddr(r.Host); err == nil {
				addrs = []netip.Addr{a}
			} else {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				found, err := e.opts.Resolve(ctx, r.Host)
				cancel()
				if err != nil {
					return nil, fmt.Errorf("looking up %s: %w", r.Host, err)
				}
				seen := map[netip.Addr]bool{}
				for _, a := range found {
					a = a.Unmap().WithZone("")
					if !seen[a] {
						seen[a] = true
						addrs = append(addrs, a)
					}
				}
				if len(addrs) == 0 {
					return nil, fmt.Errorf("looking up %s: no addresses", r.Host)
				}
			}
			bound[r.Host] = addrs
		}
		b := Binding{Host: r.Host, Port: r.Port}
		if r.Kind == rules.KindICMP {
			b.Kind = rules.KindICMP
		}
		for _, a := range addrs {
			b.Addresses = append(b.Addresses, a.String())
		}
		bindings = append(bindings, b)
	}
	return bindings, nil
}

// BreakerWarnings are what the start checks of the planned tree found
// worth telling the person, without refusing.
func (e *Enforcer) BreakerWarnings() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.plan == nil {
		return nil
	}
	return append([]string(nil), e.plan.warnings...)
}

// BreakerOn reports whether the tree's breaker is on.
func (e *Enforcer) BreakerOn() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.plan != nil && e.plan.on
}

// BreakerState is the tree's breaker: the labels it has touched so far and
// how many operations it refused.
type BreakerState struct {
	State []string `json:"state"`
	Start []string `json:"start"`
	Trips uint64   `json:"trips"`
}

// Breaker reads the tree's breaker state. False when the breaker is off.
func (e *Enforcer) Breaker() (BreakerState, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.plan == nil || !e.plan.on || len(e.groups) == 0 {
		return BreakerState{}, false
	}
	var v enforcerBreakerSlot
	root := e.groups[0].ID
	if err := e.maps.Breakers.Lookup(&root, &v); err != nil {
		return BreakerState{}, false
	}
	return BreakerState{State: LabelNames(uint32(v.Bits)), Start: LabelNames(e.plan.start), Trips: v.Trips}, true
}

// writeSlot writes the tree's breaker slot, with its starting bits, once.
func (e *Enforcer) writeSlot(root uint64) error {
	slot := enforcerBreakerSlot{Bits: uint64(e.plan.start)}
	err := e.maps.Breakers.Update(&root, &slot, ebpf.UpdateNoExist)
	if err != nil && !errors.Is(err, ebpf.ErrKeyExist) {
		return fmt.Errorf("writing the breaker state: %w", err)
	}
	return nil
}
