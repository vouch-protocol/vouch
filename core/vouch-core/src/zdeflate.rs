//! DEFLATE (RFC 1951) that writes the same bytes as zlib at level 9.
//!
//! A BitstringStatusList's `encodedList` is a gzip member, and every SDK must
//! write the same bytes for the same list (the shared vector in
//! `test-vectors/bitstring-status-list/vector.json` pins them). The reference
//! writes them with zlib: `zlib.compressobj(9, DEFLATED, -15, 8, 0)`, a raw
//! deflate stream at level 9, a 32 KiB window, memory level 8 and the default
//! strategy. The pure-Rust compressor behind `flate2` makes valid but
//! different streams, so this module follows zlib's own algorithm step by
//! step: the lazy matcher (`deflate_slow`), the hash chains, the window slide,
//! the block buffer, and the Huffman tree builder with its tie-breaking and
//! length-limiting rules (`trees.c`). Only that one configuration is
//! supported, the one the protocol uses.
//!
//! Decoding is unaffected: any inflater reads these streams.

// The code follows zlib step by step (index loops, its own arithmetic), so a
// reader can check it against deflate.c and trees.c line by line.
#![allow(
    clippy::needless_range_loop,
    clippy::manual_div_ceil,
    clippy::implicit_saturating_sub
)]

#[allow(unused_imports)]
use crate::prelude::*;

const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
const W_SIZE: usize = 1 << 15;
const W_MASK: usize = W_SIZE - 1;
const WINDOW_SIZE: usize = 2 * W_SIZE;
const HASH_BITS: u32 = 8 + 7; // memory level 8
const HASH_SIZE: usize = 1 << HASH_BITS;
const HASH_MASK: u32 = (HASH_SIZE - 1) as u32;
const HASH_SHIFT: u32 = (HASH_BITS + MIN_MATCH as u32 - 1) / MIN_MATCH as u32;
const MIN_LOOKAHEAD: usize = MAX_MATCH + MIN_MATCH + 1;
const MAX_DIST: usize = W_SIZE - MIN_LOOKAHEAD;
const TOO_FAR: usize = 4096;
// zlib's configuration for level 9.
const GOOD_LENGTH: usize = 32;
const MAX_LAZY: usize = 258;
const NICE_LENGTH: usize = 258;
const MAX_CHAIN: u32 = 4096;
// The symbol buffer: 1 << (memory level + 6) entries, flushed one short.
const LIT_BUFSIZE: usize = 1 << (8 + 6);
const SYM_END: usize = (LIT_BUFSIZE - 1) * 3;

const LENGTH_CODES: usize = 29;
const LITERALS: usize = 256;
const L_CODES: usize = LITERALS + 1 + LENGTH_CODES;
const D_CODES: usize = 30;
const BL_CODES: usize = 19;
const HEAP_SIZE: usize = 2 * L_CODES + 1;
const MAX_BITS: usize = 15;
const MAX_BL_BITS: u32 = 7;
const END_BLOCK: usize = 256;
const REP_3_6: usize = 16;
const REPZ_3_10: usize = 17;
const REPZ_11_138: usize = 18;
const SMALLEST: usize = 1;

// RFC 1951 section 3.2.5 and 3.2.7.
const EXTRA_LBITS: [u8; LENGTH_CODES] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const EXTRA_DBITS: [u8; D_CODES] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const EXTRA_BLBITS: [u8; BL_CODES] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 7];
const BL_ORDER: [usize; BL_CODES] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// One tree entry. As in zlib, `fc` is the frequency while a tree is built
/// and the code afterwards, and `dl` is the parent node while a tree is built
/// and the bit length afterwards.
#[derive(Clone, Copy, Default)]
struct Ct {
    fc: u16,
    dl: u16,
}

/// The fixed tables zlib builds once (`tr_static_init`).
struct Tables {
    static_ltree: [Ct; L_CODES + 2],
    static_dtree: [Ct; D_CODES],
    length_code: [u8; 256],
    dist_code: [u8; 512],
    base_length: [u16; LENGTH_CODES],
    base_dist: [u16; D_CODES],
}

fn bi_reverse(mut code: u32, mut len: u32) -> u16 {
    let mut res = 0u32;
    loop {
        res |= code & 1;
        code >>= 1;
        res <<= 1;
        len -= 1;
        if len == 0 {
            break;
        }
    }
    (res >> 1) as u16
}

fn gen_codes(tree: &mut [Ct], max_code: usize, bl_count: &[u16; MAX_BITS + 1]) {
    let mut next_code = [0u16; MAX_BITS + 1];
    let mut code: u32 = 0;
    for bits in 1..=MAX_BITS {
        code = (code + bl_count[bits - 1] as u32) << 1;
        next_code[bits] = code as u16;
    }
    for entry in tree.iter_mut().take(max_code + 1) {
        let len = entry.dl as usize;
        if len == 0 {
            continue;
        }
        entry.fc = bi_reverse(next_code[len] as u32, len as u32);
        next_code[len] = next_code[len].wrapping_add(1);
    }
}

impl Tables {
    fn new() -> Self {
        let mut t = Tables {
            static_ltree: [Ct::default(); L_CODES + 2],
            static_dtree: [Ct::default(); D_CODES],
            length_code: [0; 256],
            dist_code: [0; 512],
            base_length: [0; LENGTH_CODES],
            base_dist: [0; D_CODES],
        };
        let mut length = 0usize;
        let mut code = 0usize;
        while code < LENGTH_CODES - 1 {
            t.base_length[code] = length as u16;
            for _ in 0..(1usize << EXTRA_LBITS[code]) {
                t.length_code[length] = code as u8;
                length += 1;
            }
            code += 1;
        }
        // Length 258 has two encodings; zlib uses code 285.
        t.length_code[length - 1] = code as u8;
        let mut dist = 0usize;
        code = 0;
        while code < 16 {
            t.base_dist[code] = dist as u16;
            for _ in 0..(1usize << EXTRA_DBITS[code]) {
                t.dist_code[dist] = code as u8;
                dist += 1;
            }
            code += 1;
        }
        dist >>= 7;
        while code < D_CODES {
            t.base_dist[code] = (dist << 7) as u16;
            for _ in 0..(1usize << (EXTRA_DBITS[code] - 7)) {
                t.dist_code[256 + dist] = code as u8;
                dist += 1;
            }
            code += 1;
        }
        let mut bl_count = [0u16; MAX_BITS + 1];
        for (n, entry) in t.static_ltree.iter_mut().enumerate() {
            let len = match n {
                0..=143 => 8,
                144..=255 => 9,
                256..=279 => 7,
                _ => 8,
            };
            entry.dl = len;
            bl_count[len as usize] += 1;
        }
        gen_codes(&mut t.static_ltree, L_CODES + 1, &bl_count);
        for (n, entry) in t.static_dtree.iter_mut().enumerate() {
            entry.dl = 5;
            entry.fc = bi_reverse(n as u32, 5);
        }
        t
    }

    fn d_code(&self, dist: usize) -> usize {
        if dist < 256 {
            self.dist_code[dist] as usize
        } else {
            self.dist_code[256 + (dist >> 7)] as usize
        }
    }
}

/// The parameters of one of the three trees (zlib's `static_tree_desc`).
struct Desc<'a> {
    stree: Option<&'a [Ct]>,
    extra: &'a [u8],
    base: usize,
    elems: usize,
    max_length: u32,
}

/// The heap and counters shared by the tree builder (fields of zlib's
/// `deflate_state`).
struct TreeWork {
    heap: [usize; HEAP_SIZE],
    heap_len: usize,
    heap_max: usize,
    depth: [u8; HEAP_SIZE],
    bl_count: [u16; MAX_BITS + 1],
    opt_len: u64,
    static_len: u64,
}

impl TreeWork {
    fn smaller(&self, tree: &[Ct], n: usize, m: usize) -> bool {
        tree[n].fc < tree[m].fc || (tree[n].fc == tree[m].fc && self.depth[n] <= self.depth[m])
    }

    fn pqdownheap(&mut self, tree: &[Ct], mut k: usize) {
        let v = self.heap[k];
        let mut j = k << 1;
        while j <= self.heap_len {
            if j < self.heap_len && self.smaller(tree, self.heap[j + 1], self.heap[j]) {
                j += 1;
            }
            if self.smaller(tree, v, self.heap[j]) {
                break;
            }
            self.heap[k] = self.heap[j];
            k = j;
            j <<= 1;
        }
        self.heap[k] = v;
    }

    fn gen_bitlen(&mut self, tree: &mut [Ct], max_code: usize, desc: &Desc) {
        let mut overflow: i32 = 0;
        self.bl_count = [0; MAX_BITS + 1];
        tree[self.heap[self.heap_max]].dl = 0;
        let mut h = self.heap_max + 1;
        while h < HEAP_SIZE {
            let n = self.heap[h];
            let mut bits = tree[tree[n].dl as usize].dl as u32 + 1;
            if bits > desc.max_length {
                bits = desc.max_length;
                overflow += 1;
            }
            tree[n].dl = bits as u16;
            h += 1;
            if n > max_code {
                continue;
            }
            self.bl_count[bits as usize] += 1;
            let xbits = if n >= desc.base {
                desc.extra[n - desc.base] as u32
            } else {
                0
            };
            let f = tree[n].fc as u64;
            self.opt_len = self
                .opt_len
                .wrapping_add(f.wrapping_mul((bits + xbits) as u64));
            if let Some(stree) = desc.stree {
                self.static_len = self
                    .static_len
                    .wrapping_add(f.wrapping_mul((stree[n].dl as u32 + xbits) as u64));
            }
        }
        if overflow == 0 {
            return;
        }
        let max_length = desc.max_length as usize;
        loop {
            let mut bits = max_length - 1;
            while self.bl_count[bits] == 0 {
                bits -= 1;
            }
            self.bl_count[bits] -= 1;
            self.bl_count[bits + 1] += 2;
            self.bl_count[max_length] -= 1;
            overflow -= 2;
            if overflow <= 0 {
                break;
            }
        }
        h = HEAP_SIZE;
        let mut bits = max_length;
        while bits != 0 {
            let mut n = self.bl_count[bits];
            while n != 0 {
                h -= 1;
                let m = self.heap[h];
                if m > max_code {
                    continue;
                }
                if tree[m].dl as usize != bits {
                    let delta = (bits as u64).wrapping_sub(tree[m].dl as u64);
                    self.opt_len = self
                        .opt_len
                        .wrapping_add(delta.wrapping_mul(tree[m].fc as u64));
                    tree[m].dl = bits as u16;
                }
                n -= 1;
            }
            bits -= 1;
        }
    }

    /// Build one Huffman tree; answers its largest code with a nonzero
    /// frequency (zlib's `desc->max_code`).
    fn build_tree(&mut self, tree: &mut [Ct], desc: &Desc) -> usize {
        let elems = desc.elems;
        let mut max_code: isize = -1;
        self.heap_len = 0;
        self.heap_max = HEAP_SIZE;
        for n in 0..elems {
            if tree[n].fc != 0 {
                self.heap_len += 1;
                self.heap[self.heap_len] = n;
                max_code = n as isize;
                self.depth[n] = 0;
            } else {
                tree[n].dl = 0;
            }
        }
        // At least two codes of nonzero frequency.
        while self.heap_len < 2 {
            let node = if max_code < 2 {
                max_code += 1;
                max_code as usize
            } else {
                0
            };
            self.heap_len += 1;
            self.heap[self.heap_len] = node;
            tree[node].fc = 1;
            self.depth[node] = 0;
            self.opt_len = self.opt_len.wrapping_sub(1);
            if let Some(stree) = desc.stree {
                self.static_len = self.static_len.wrapping_sub(stree[node].dl as u64);
            }
        }
        let max_code = max_code as usize;
        let mut n = self.heap_len / 2;
        while n >= 1 {
            self.pqdownheap(tree, n);
            n -= 1;
        }
        let mut node = elems;
        loop {
            // pqremove
            let n = self.heap[SMALLEST];
            self.heap[SMALLEST] = self.heap[self.heap_len];
            self.heap_len -= 1;
            self.pqdownheap(tree, SMALLEST);
            let m = self.heap[SMALLEST];
            self.heap_max -= 1;
            self.heap[self.heap_max] = n;
            self.heap_max -= 1;
            self.heap[self.heap_max] = m;
            tree[node].fc = tree[n].fc.wrapping_add(tree[m].fc);
            self.depth[node] = self.depth[n].max(self.depth[m]) + 1;
            tree[n].dl = node as u16;
            tree[m].dl = node as u16;
            self.heap[SMALLEST] = node;
            node += 1;
            self.pqdownheap(tree, SMALLEST);
            if self.heap_len < 2 {
                break;
            }
        }
        self.heap_max -= 1;
        self.heap[self.heap_max] = self.heap[SMALLEST];
        self.gen_bitlen(tree, max_code, desc);
        let bl_count = self.bl_count;
        gen_codes(tree, max_code, &bl_count);
        max_code
    }
}

/// Bits out, least significant first (zlib's `send_bits` and `bi_windup`).
struct Bits {
    out: Vec<u8>,
    acc: u64,
    n: u32,
}

impl Bits {
    fn send(&mut self, value: u32, len: u32) {
        self.acc |= (value as u64) << self.n;
        self.n += len;
        while self.n >= 8 {
            self.out.push(self.acc as u8);
            self.acc >>= 8;
            self.n -= 8;
        }
    }

    fn windup(&mut self) {
        if self.n > 0 {
            self.out.push(self.acc as u8);
        }
        self.acc = 0;
        self.n = 0;
    }

    fn code(&mut self, c: usize, tree: &[Ct]) {
        self.send(tree[c].fc as u32, tree[c].dl as u32);
    }
}

struct Deflate<'a> {
    input: &'a [u8],
    next_in: usize,
    t: Tables,
    window: Vec<u8>,
    prev: Vec<u16>,
    head: Vec<u16>,
    ins_h: u32,
    block_start: i64,
    match_length: usize,
    prev_match: usize,
    match_available: bool,
    strstart: usize,
    match_start: usize,
    lookahead: usize,
    prev_length: usize,
    insert: usize,
    dyn_ltree: [Ct; HEAP_SIZE],
    dyn_dtree: [Ct; 2 * D_CODES + 1],
    bl_tree: [Ct; 2 * BL_CODES + 1],
    l_max_code: usize,
    d_max_code: usize,
    w: TreeWork,
    sym_buf: Vec<u8>,
    sym_next: usize,
    bits: Bits,
}

impl<'a> Deflate<'a> {
    fn new(input: &'a [u8]) -> Self {
        let mut d = Deflate {
            input,
            next_in: 0,
            t: Tables::new(),
            // Room past the window for the matcher's look-ahead reads.
            window: vec![0; WINDOW_SIZE + MAX_MATCH + 1],
            prev: vec![0; W_SIZE],
            head: vec![0; HASH_SIZE],
            ins_h: 0,
            block_start: 0,
            match_length: MIN_MATCH - 1,
            prev_match: 0,
            match_available: false,
            strstart: 0,
            match_start: 0,
            lookahead: 0,
            prev_length: MIN_MATCH - 1,
            insert: 0,
            dyn_ltree: [Ct::default(); HEAP_SIZE],
            dyn_dtree: [Ct::default(); 2 * D_CODES + 1],
            bl_tree: [Ct::default(); 2 * BL_CODES + 1],
            l_max_code: 0,
            d_max_code: 0,
            w: TreeWork {
                heap: [0; HEAP_SIZE],
                heap_len: 0,
                heap_max: 0,
                depth: [0; HEAP_SIZE],
                bl_count: [0; MAX_BITS + 1],
                opt_len: 0,
                static_len: 0,
            },
            sym_buf: vec![0; LIT_BUFSIZE * 3],
            sym_next: 0,
            bits: Bits {
                out: Vec::with_capacity(input.len() / 4 + 64),
                acc: 0,
                n: 0,
            },
        };
        d.init_block();
        d
    }

    fn init_block(&mut self) {
        for e in self.dyn_ltree.iter_mut().take(L_CODES) {
            e.fc = 0;
        }
        for e in self.dyn_dtree.iter_mut().take(D_CODES) {
            e.fc = 0;
        }
        for e in self.bl_tree.iter_mut().take(BL_CODES) {
            e.fc = 0;
        }
        self.dyn_ltree[END_BLOCK].fc = 1;
        self.w.opt_len = 0;
        self.w.static_len = 0;
        self.sym_next = 0;
    }

    fn update_hash(h: u32, c: u8) -> u32 {
        ((h << HASH_SHIFT) ^ c as u32) & HASH_MASK
    }

    /// zlib's INSERT_STRING: answers the previous head of the chain.
    fn insert_string(&mut self, s: usize) -> usize {
        self.ins_h = Self::update_hash(self.ins_h, self.window[s + MIN_MATCH - 1]);
        let head = self.head[self.ins_h as usize];
        self.prev[s & W_MASK] = head;
        self.head[self.ins_h as usize] = s as u16;
        head as usize
    }

    fn slide_hash(&mut self) {
        for p in self.head.iter_mut().chain(self.prev.iter_mut()) {
            *p = if *p as usize >= W_SIZE {
                *p - W_SIZE as u16
            } else {
                0
            };
        }
    }

    fn fill_window(&mut self) {
        loop {
            let mut more = WINDOW_SIZE - self.lookahead - self.strstart;
            if self.strstart >= W_SIZE + MAX_DIST {
                self.window.copy_within(W_SIZE..W_SIZE + (W_SIZE - more), 0);
                self.match_start = self.match_start.wrapping_sub(W_SIZE);
                self.strstart -= W_SIZE;
                self.block_start -= W_SIZE as i64;
                if self.insert > self.strstart {
                    self.insert = self.strstart;
                }
                self.slide_hash();
                more += W_SIZE;
            }
            let avail = self.input.len() - self.next_in;
            if avail == 0 {
                break;
            }
            let n = avail.min(more);
            let at = self.strstart + self.lookahead;
            self.window[at..at + n].copy_from_slice(&self.input[self.next_in..self.next_in + n]);
            self.next_in += n;
            self.lookahead += n;
            if self.lookahead + self.insert >= MIN_MATCH {
                let mut s = self.strstart - self.insert;
                self.ins_h = self.window[s] as u32;
                self.ins_h = Self::update_hash(self.ins_h, self.window[s + 1]);
                while self.insert > 0 {
                    self.ins_h = Self::update_hash(self.ins_h, self.window[s + MIN_MATCH - 1]);
                    self.prev[s & W_MASK] = self.head[self.ins_h as usize];
                    self.head[self.ins_h as usize] = s as u16;
                    s += 1;
                    self.insert -= 1;
                    if self.lookahead + self.insert < MIN_MATCH {
                        break;
                    }
                }
            }
            if !(self.lookahead < MIN_LOOKAHEAD && self.next_in < self.input.len()) {
                break;
            }
        }
    }

    fn longest_match(&mut self, mut cur_match: usize) -> usize {
        let mut chain_length = MAX_CHAIN;
        let scan = self.strstart;
        let mut best_len = self.prev_length;
        let mut nice_match = NICE_LENGTH;
        let limit = if self.strstart > MAX_DIST {
            self.strstart - MAX_DIST
        } else {
            0
        };
        let strend = self.strstart + MAX_MATCH;
        let win = &self.window;
        let mut scan_end1 = win[scan + best_len - 1];
        let mut scan_end = win[scan + best_len];
        if self.prev_length >= GOOD_LENGTH {
            chain_length >>= 2;
        }
        if nice_match > self.lookahead {
            nice_match = self.lookahead;
        }
        loop {
            let m = cur_match;
            if !(win[m + best_len] != scan_end
                || win[m + best_len - 1] != scan_end1
                || win[m] != win[scan]
                || win[m + 1] != win[scan + 1])
            {
                // Bytes 0 and 1 match; byte 2 matches by the hash. Compare
                // from byte 3, eight at a time, as zlib does.
                let mut s = scan + 2;
                let mut mm = m + 2;
                loop {
                    let mut mismatch = false;
                    for _ in 0..8 {
                        s += 1;
                        mm += 1;
                        if win[s] != win[mm] {
                            mismatch = true;
                            break;
                        }
                    }
                    if mismatch || s >= strend {
                        break;
                    }
                }
                let len = MAX_MATCH - (strend - s);
                if len > best_len {
                    self.match_start = cur_match;
                    best_len = len;
                    if len >= nice_match {
                        break;
                    }
                    scan_end1 = win[scan + best_len - 1];
                    scan_end = win[scan + best_len];
                }
            }
            cur_match = self.prev[cur_match & W_MASK] as usize;
            if cur_match <= limit {
                break;
            }
            chain_length -= 1;
            if chain_length == 0 {
                break;
            }
        }
        best_len.min(self.lookahead)
    }

    fn tally_lit(&mut self, c: u8) -> bool {
        self.sym_buf[self.sym_next] = 0;
        self.sym_buf[self.sym_next + 1] = 0;
        self.sym_buf[self.sym_next + 2] = c;
        self.sym_next += 3;
        self.dyn_ltree[c as usize].fc += 1;
        self.sym_next == SYM_END
    }

    fn tally_dist(&mut self, dist: usize, len: usize) -> bool {
        self.sym_buf[self.sym_next] = dist as u8;
        self.sym_buf[self.sym_next + 1] = (dist >> 8) as u8;
        self.sym_buf[self.sym_next + 2] = len as u8;
        self.sym_next += 3;
        let lcode = self.t.length_code[len] as usize + LITERALS + 1;
        self.dyn_ltree[lcode].fc += 1;
        let dcode = self.t.d_code(dist - 1);
        self.dyn_dtree[dcode].fc += 1;
        self.sym_next == SYM_END
    }

    fn scan_tree(bl_tree: &mut [Ct], tree: &mut [Ct], max_code: usize) {
        let mut prevlen: i32 = -1;
        let mut nextlen = tree[0].dl as i32;
        let mut count = 0;
        let (mut max_count, mut min_count) = (7, 4);
        if nextlen == 0 {
            max_count = 138;
            min_count = 3;
        }
        tree[max_code + 1].dl = 0xffff; // guard
        for n in 0..=max_code {
            let curlen = nextlen;
            nextlen = tree[n + 1].dl as i32;
            count += 1;
            if count < max_count && curlen == nextlen {
                continue;
            } else if count < min_count {
                bl_tree[curlen as usize].fc += count as u16;
            } else if curlen != 0 {
                if curlen != prevlen {
                    bl_tree[curlen as usize].fc += 1;
                }
                bl_tree[REP_3_6].fc += 1;
            } else if count <= 10 {
                bl_tree[REPZ_3_10].fc += 1;
            } else {
                bl_tree[REPZ_11_138].fc += 1;
            }
            count = 0;
            prevlen = curlen;
            if nextlen == 0 {
                max_count = 138;
                min_count = 3;
            } else if curlen == nextlen {
                max_count = 6;
                min_count = 3;
            } else {
                max_count = 7;
                min_count = 4;
            }
        }
    }

    fn send_tree(bits: &mut Bits, bl_tree: &[Ct], tree: &[Ct], max_code: usize) {
        let mut prevlen: i32 = -1;
        let mut nextlen = tree[0].dl as i32;
        let mut count: i32 = 0;
        let (mut max_count, mut min_count) = (7, 4);
        if nextlen == 0 {
            max_count = 138;
            min_count = 3;
        }
        for n in 0..=max_code {
            let curlen = nextlen;
            nextlen = tree[n + 1].dl as i32;
            count += 1;
            if count < max_count && curlen == nextlen {
                continue;
            } else if count < min_count {
                loop {
                    bits.code(curlen as usize, bl_tree);
                    count -= 1;
                    if count == 0 {
                        break;
                    }
                }
            } else if curlen != 0 {
                if curlen != prevlen {
                    bits.code(curlen as usize, bl_tree);
                    count -= 1;
                }
                bits.code(REP_3_6, bl_tree);
                bits.send((count - 3) as u32, 2);
            } else if count <= 10 {
                bits.code(REPZ_3_10, bl_tree);
                bits.send((count - 3) as u32, 3);
            } else {
                bits.code(REPZ_11_138, bl_tree);
                bits.send((count - 11) as u32, 7);
            }
            count = 0;
            prevlen = curlen;
            if nextlen == 0 {
                max_count = 138;
                min_count = 3;
            } else if curlen == nextlen {
                max_count = 6;
                min_count = 3;
            } else {
                max_count = 7;
                min_count = 4;
            }
        }
    }

    fn compress_block(&mut self, dynamic: bool) {
        let (ltree, dtree): (&[Ct], &[Ct]) = if dynamic {
            (&self.dyn_ltree, &self.dyn_dtree)
        } else {
            (&self.t.static_ltree, &self.t.static_dtree)
        };
        let mut sx = 0;
        while sx < self.sym_next {
            let mut dist = self.sym_buf[sx] as usize | ((self.sym_buf[sx + 1] as usize) << 8);
            let mut lc = self.sym_buf[sx + 2] as usize;
            sx += 3;
            if dist == 0 {
                self.bits.code(lc, ltree);
            } else {
                let code = self.t.length_code[lc] as usize;
                self.bits.code(code + LITERALS + 1, ltree);
                let extra = EXTRA_LBITS[code] as u32;
                if extra != 0 {
                    lc -= self.t.base_length[code] as usize;
                    self.bits.send(lc as u32, extra);
                }
                dist -= 1;
                let code = self.t.d_code(dist);
                self.bits.code(code, dtree);
                let extra = EXTRA_DBITS[code] as u32;
                if extra != 0 {
                    dist -= self.t.base_dist[code] as usize;
                    self.bits.send(dist as u32, extra);
                }
            }
        }
        self.bits.code(END_BLOCK, ltree);
    }

    fn flush_block(&mut self, last: bool) {
        let buf = if self.block_start >= 0 {
            Some(self.block_start as usize)
        } else {
            None
        };
        let stored_len = (self.strstart as i64 - self.block_start) as u64;
        let l_desc = Desc {
            stree: Some(&self.t.static_ltree),
            extra: &EXTRA_LBITS,
            base: LITERALS + 1,
            elems: L_CODES,
            max_length: MAX_BITS as u32,
        };
        self.l_max_code = self.w.build_tree(&mut self.dyn_ltree, &l_desc);
        let d_desc = Desc {
            stree: Some(&self.t.static_dtree),
            extra: &EXTRA_DBITS,
            base: 0,
            elems: D_CODES,
            max_length: MAX_BITS as u32,
        };
        self.d_max_code = self.w.build_tree(&mut self.dyn_dtree, &d_desc);
        // build_bl_tree
        Self::scan_tree(&mut self.bl_tree, &mut self.dyn_ltree, self.l_max_code);
        Self::scan_tree(&mut self.bl_tree, &mut self.dyn_dtree, self.d_max_code);
        let bl_desc = Desc {
            stree: None,
            extra: &EXTRA_BLBITS,
            base: 0,
            elems: BL_CODES,
            max_length: MAX_BL_BITS,
        };
        self.w.build_tree(&mut self.bl_tree, &bl_desc);
        let mut max_blindex = BL_CODES - 1;
        while max_blindex >= 3 {
            if self.bl_tree[BL_ORDER[max_blindex]].dl != 0 {
                break;
            }
            max_blindex -= 1;
        }
        self.w.opt_len = self
            .w
            .opt_len
            .wrapping_add(3 * (max_blindex as u64 + 1) + 5 + 5 + 4);

        let mut opt_lenb = self.w.opt_len.wrapping_add(3 + 7) >> 3;
        let static_lenb = self.w.static_len.wrapping_add(3 + 7) >> 3;
        if static_lenb <= opt_lenb {
            opt_lenb = static_lenb;
        }
        let last_bit = last as u32;
        match buf {
            Some(start) if stored_len + 4 <= opt_lenb => {
                // A stored block (type 0).
                self.bits.send(last_bit, 3);
                self.bits.windup();
                let len = stored_len as u16;
                self.bits.out.extend_from_slice(&len.to_le_bytes());
                self.bits.out.extend_from_slice(&(!len).to_le_bytes());
                self.bits
                    .out
                    .extend_from_slice(&self.window[start..start + stored_len as usize]);
            }
            _ if static_lenb == opt_lenb => {
                self.bits.send((1 << 1) + last_bit, 3);
                self.compress_block(false);
            }
            _ => {
                self.bits.send((2 << 1) + last_bit, 3);
                let (lcodes, dcodes, blcodes) =
                    (self.l_max_code + 1, self.d_max_code + 1, max_blindex + 1);
                self.bits.send((lcodes - 257) as u32, 5);
                self.bits.send((dcodes - 1) as u32, 5);
                self.bits.send((blcodes - 4) as u32, 4);
                for &rank in BL_ORDER.iter().take(blcodes) {
                    self.bits.send(self.bl_tree[rank].dl as u32, 3);
                }
                Self::send_tree(&mut self.bits, &self.bl_tree, &self.dyn_ltree, lcodes - 1);
                Self::send_tree(&mut self.bits, &self.bl_tree, &self.dyn_dtree, dcodes - 1);
                self.compress_block(true);
            }
        }
        self.init_block();
        if last {
            self.bits.windup();
        }
        self.block_start = self.strstart as i64;
    }

    /// zlib's `deflate_slow`, run once over the whole input with Z_FINISH.
    fn run(mut self) -> Vec<u8> {
        loop {
            if self.lookahead < MIN_LOOKAHEAD {
                self.fill_window();
                if self.lookahead == 0 {
                    break;
                }
            }
            let mut hash_head = 0usize;
            if self.lookahead >= MIN_MATCH {
                hash_head = self.insert_string(self.strstart);
            }
            self.prev_length = self.match_length;
            self.prev_match = self.match_start;
            self.match_length = MIN_MATCH - 1;
            if hash_head != 0
                && self.prev_length < MAX_LAZY
                && self.strstart - hash_head <= MAX_DIST
            {
                self.match_length = self.longest_match(hash_head);
                if self.match_length == MIN_MATCH && self.strstart - self.match_start > TOO_FAR {
                    self.match_length = MIN_MATCH - 1;
                }
            }
            if self.prev_length >= MIN_MATCH && self.match_length <= self.prev_length {
                let max_insert = self.strstart + self.lookahead - MIN_MATCH;
                let bflush = self.tally_dist(
                    self.strstart - 1 - self.prev_match,
                    self.prev_length - MIN_MATCH,
                );
                self.lookahead -= self.prev_length - 1;
                self.prev_length -= 2;
                loop {
                    self.strstart += 1;
                    if self.strstart <= max_insert {
                        self.insert_string(self.strstart);
                    }
                    self.prev_length -= 1;
                    if self.prev_length == 0 {
                        break;
                    }
                }
                self.match_available = false;
                self.match_length = MIN_MATCH - 1;
                self.strstart += 1;
                if bflush {
                    self.flush_block(false);
                }
            } else if self.match_available {
                let bflush = self.tally_lit(self.window[self.strstart - 1]);
                if bflush {
                    self.flush_block(false);
                }
                self.strstart += 1;
                self.lookahead -= 1;
            } else {
                self.match_available = true;
                self.strstart += 1;
                self.lookahead -= 1;
            }
        }
        if self.match_available {
            self.tally_lit(self.window[self.strstart - 1]);
            self.match_available = false;
        }
        self.insert = self.strstart.min(MIN_MATCH - 1);
        self.flush_block(true);
        self.bits.out
    }
}

/// A raw DEFLATE stream of `input`, byte for byte what
/// `zlib.compressobj(9, zlib.DEFLATED, -15, 8, 0)` writes for it.
pub fn deflate_raw(input: &[u8]) -> Vec<u8> {
    Deflate::new(input).run()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "std")]
    use flate2::{Decompress, FlushDecompress};
    use sha2::{Digest, Sha256};

    // The inflater is flate2, part of the std build only. The bytes are
    // checked against zlib's in both builds.
    #[cfg(feature = "std")]
    fn inflate(data: &[u8], size: usize) -> Vec<u8> {
        let mut d = Decompress::new(false);
        let mut out = Vec::with_capacity(size + 16);
        d.decompress_vec(data, &mut out, FlushDecompress::Finish)
            .unwrap();
        out
    }

    fn lcg(n: usize) -> Vec<u8> {
        let mut seed: u32 = 12345;
        (0..n)
            .map(|_| {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
                (seed >> 16) as u8
            })
            .collect()
    }

    /// Length and SHA-256 of what CPython's zlib (1.3.1) writes for each
    /// input with compressobj(9, DEFLATED, -15, 8, 0), computed there.
    #[test]
    fn matches_zlib_level_9() {
        let cases: Vec<(Vec<u8>, usize, &str)> = vec![
            (
                vec![],
                2,
                "9b4fb24edd6d1d8830e272398263cdbf026b97392cc35387b991dc0248a628f9",
            ),
            (
                (0..200_000).map(|i| (i % 7) as u8).collect(),
                314,
                "93aee3139f264818ebb8353490ee063d55514184f49d38960852a44224e75d42",
            ),
            (
                lcg(100_000),
                100_035,
                "0dfba0b0bd9666aba7a8c9b3611743b19bc2bc35a914f8c3db53fdc4059f2f07",
            ),
            (
                lcg(300_000).iter().map(|b| b & 3).collect(),
                85_823,
                "c17836c2264f32dba317d9c2316da59eccb4389f036fdc6e3c4d79471e5e625a",
            ),
        ];
        for (input, len, digest) in cases {
            let packed = deflate_raw(&input);
            assert_eq!(packed.len(), len);
            assert_eq!(hex::encode(Sha256::digest(&packed)), digest);
            #[cfg(feature = "std")]
            assert_eq!(inflate(&packed, input.len()), input);
        }
    }
}
