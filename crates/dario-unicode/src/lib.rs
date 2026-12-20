//! Unicode normalization and word classes shared by CLI consumers.
mod tables;

pub use tables::UNICODE_VERSION;

use tables::{CANONICAL, CANONICAL_CHARS, COMBINING_CLASS, COMPAT, COMPAT_CHARS, COMPOSITION};

const S_BASE: u32 = 0xAC00;
const L_BASE: u32 = 0x1100;
const V_BASE: u32 = 0x1161;
const T_BASE: u32 = 0x11A7;
const L_COUNT: u32 = 19;
const V_COUNT: u32 = 21;
const T_COUNT: u32 = 28;
const N_COUNT: u32 = V_COUNT * T_COUNT;
const S_COUNT: u32 = L_COUNT * N_COUNT;

pub fn nfc(text: &str) -> String {
    normalize(text, false)
}

pub fn nfkc(text: &str) -> String {
    normalize(text, true)
}

pub fn nfd(text: &str) -> String {
    decomposed(text, false).into_iter().filter_map(char::from_u32).collect()
}

pub fn nfkd(text: &str) -> String {
    decomposed(text, true).into_iter().filter_map(char::from_u32).collect()
}

fn decomposed(text: &str, compat: bool) -> Vec<u32> {
    let mut chars = Vec::with_capacity(text.len());
    for ch in text.chars() {
        decompose(ch as u32, compat, &mut chars);
    }
    reorder(&mut chars);
    chars
}

fn normalize(text: &str, compat: bool) -> String {
    if text.is_ascii() {
        return text.to_string();
    }
    let mut chars = decomposed(text, compat);
    compose(&mut chars);
    chars.into_iter().filter_map(char::from_u32).collect()
}

pub fn word_class(c: char) -> u8 {
    let cp = c as u32;
    match tables::WORD_CLASS.binary_search_by(|&(first, last, _)| {
        if last < cp {
            std::cmp::Ordering::Less
        } else if first > cp {
            std::cmp::Ordering::Greater
        } else {
            std::cmp::Ordering::Equal
        }
    }) {
        Ok(index) => tables::WORD_CLASS[index].2,
        Err(_) => 0,
    }
}

pub fn word_start(c: char) -> bool {
    matches!(word_class(c), 1 | 2)
}

pub fn word_char(c: char) -> bool {
    word_class(c) != 0
}

fn combining_class(cp: u32) -> u8 {
    if cp < 0x300 {
        return 0;
    }
    match COMBINING_CLASS.binary_search_by(|&(first, last, _)| {
        if last < cp {
            std::cmp::Ordering::Less
        } else if first > cp {
            std::cmp::Ordering::Greater
        } else {
            std::cmp::Ordering::Equal
        }
    }) {
        Ok(index) => COMBINING_CLASS[index].2,
        Err(_) => 0,
    }
}

fn lookup(index: &[(u32, u16, u8)], chars: &'static [u32], cp: u32) -> Option<&'static [u32]> {
    let found = index.binary_search_by_key(&cp, |&(key, _, _)| key).ok()?;
    let (_, start, len) = index[found];
    Some(&chars[start as usize..start as usize + len as usize])
}

fn decompose(cp: u32, compat: bool, out: &mut Vec<u32>) {
    if cp < 0xA0 {
        out.push(cp);
        return;
    }
    if (S_BASE..S_BASE + S_COUNT).contains(&cp) {
        let index = cp - S_BASE;
        out.push(L_BASE + index / N_COUNT);
        out.push(V_BASE + (index % N_COUNT) / T_COUNT);
        if index % T_COUNT != 0 {
            out.push(T_BASE + index % T_COUNT);
        }
        return;
    }
    let mapped = compat
        .then(|| lookup(COMPAT, COMPAT_CHARS, cp))
        .flatten()
        .or_else(|| lookup(CANONICAL, CANONICAL_CHARS, cp));
    match mapped {
        Some(full) => out.extend_from_slice(full),
        None => out.push(cp),
    }
}

fn reorder(chars: &mut [u32]) {
    let mut scratch = Vec::new();
    let mut start = 0;
    while start < chars.len() {
        if combining_class(chars[start]) == 0 {
            start += 1;
            continue;
        }
        let mut end = start + 1;
        while end < chars.len() && combining_class(chars[end]) != 0 {
            end += 1;
        }
        let run = &mut chars[start..end];
        if run.len() <= 32 {
            run.sort_by_key(|&cp| combining_class(cp));
        } else if !run.is_sorted_by_key(|&cp| combining_class(cp)) {
            // Canonical order is stable within each of the 256 classes.
            let mut next = [0usize; 256];
            for &cp in run.iter() {
                next[combining_class(cp) as usize] += 1;
            }
            let mut offset = 0;
            for count in &mut next {
                let len = *count;
                *count = offset;
                offset += len;
            }
            scratch.resize(run.len(), 0);
            for &cp in run.iter() {
                let slot = &mut next[combining_class(cp) as usize];
                scratch[*slot] = cp;
                *slot += 1;
            }
            run.copy_from_slice(&scratch);
        }
        start = end;
    }
}

fn compose_pair(first: u32, second: u32) -> Option<u32> {
    if (L_BASE..L_BASE + L_COUNT).contains(&first) && (V_BASE..V_BASE + V_COUNT).contains(&second) {
        return Some(S_BASE + ((first - L_BASE) * V_COUNT + (second - V_BASE)) * T_COUNT);
    }
    if (S_BASE..S_BASE + S_COUNT).contains(&first)
        && (first - S_BASE) % T_COUNT == 0
        && (T_BASE + 1..T_BASE + T_COUNT).contains(&second)
    {
        return Some(first + (second - T_BASE));
    }
    COMPOSITION
        .binary_search_by_key(&(first, second), |&(a, b, _)| (a, b))
        .ok()
        .map(|index| COMPOSITION[index].2)
}

fn compose(chars: &mut Vec<u32>) {
    let mut out = 0;
    let mut starter: Option<usize> = None;
    // Class of the last character kept after the starter; `None` while the
    // starter is the last character kept.
    let mut last_class: Option<u8> = None;
    for read in 0..chars.len() {
        let cp = chars[read];
        let class = combining_class(cp);
        if let Some(at) = starter {
            let blocked = last_class.is_some_and(|last| last >= class);
            if !blocked {
                if let Some(composite) = compose_pair(chars[at], cp) {
                    chars[at] = composite;
                    continue;
                }
            }
        }
        if class == 0 {
            starter = Some(out);
            last_class = None;
        } else {
            last_class = Some(class);
        }
        chars[out] = cp;
        out += 1;
    }
    chars.truncate(out);
}
